const UA = 'plugin-safety-check/0.1';
const MAX_FILES = 12, MAX_FILE = 180000, MAX_TOTAL = 1000000;
const RULES = [
  ['credentials', 'Credential or secret access', /process\.env|os\.environ|dotenv|credentials|api[_-]?key|private[_-]?key|\.ssh|\.aws|keychain|password/i],
  ['filesystem', 'Local file access', /readFile|writeFile|fs\.|open\(|Path\(|~\/|\/etc\/|\/Users\//i],
  ['network', 'Outbound network access', /fetch\(|axios|requests\.|https?:\/\/|WebSocket|urllib|curl\s/i],
  ['execution', 'Command or code execution', /child_process|exec\(|spawn\(|subprocess|eval\(|Function\(|os\.system/i],
  ['install', 'Install or lifecycle behavior', /postinstall|preinstall|prepare|curl.+\|.+sh|npx\s|pip\s+install|npm\s+install/i],
  ['instructions', 'Agent or tool instructions', /mcp|tool[_ -]?description|SKILL\.md|hook|system prompt|ignore previous instructions/i],
  ['external', 'Floating or external content', /git\+|github:|https?:\/\/|npx\s|curl\s/i]
];
const allowed = p => /(^|\/)(SKILL\.md|AGENTS\.md|package\.json|package-lock\.json|pyproject\.toml|requirements[^/]*\.txt|Dockerfile|[^/]+\.(js|cjs|mjs|ts|tsx|py|sh|json|yaml|yml|toml|md))$/i.test(p) && !/(^|\/)(node_modules|dist|build|vendor|\.git)\//.test(p);
const rank = p => /(^|\/)(SKILL\.md|AGENTS\.md|package\.json|pyproject\.toml|Dockerfile)$/i.test(p) ? 0 : /hook|mcp|server|install/i.test(p) ? 1 : 2;
async function gh(path) {
  const r = await fetch('https://api.github.com' + path, {headers:{'Accept':'application/vnd.github+json','User-Agent':UA}, signal:AbortSignal.timeout(10000)});
  if (!r.ok) { const e = new Error(r.status === 403 ? 'GitHub API rate limit or access restriction' : 'GitHub API returned ' + r.status); e.status = r.status; throw e; }
  return r.json();
}
function redact(s) {
  return s.replace(/(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16})/g,'[REDACTED]')
    .replace(/((?:password|secret|token|api[_-]?key)\s*[:=]\s*['"]?)[^\s'",}]+/ig,'$1[REDACTED]').slice(0,260);
}
module.exports = async (req,res) => {
  res.setHeader('Cache-Control','no-store');
  if (req.method !== 'GET') return res.status(405).json({error:'Use GET'});
  try {
    const input = String(req.query.url || '');
    if (input.length > 300) return res.status(400).json({error:'URL is too long'});
    let u;
    try { u = new URL(input); } catch { return res.status(400).json({error:'Enter a GitHub repository URL'}); }
    const m = u.pathname.match(/^\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/);
    if (u.protocol !== 'https:' || u.hostname !== 'github.com' || u.username || u.password || u.port || u.search || u.hash || !m || m[1] === '.' || m[1] === '..' || m[2] === '.' || m[2] === '..') return res.status(400).json({error:'Use an exact https://github.com/owner/repo URL'});
    const owner = m[1], repo = m[2], path = '/repos/' + encodeURIComponent(owner) + '/' + encodeURIComponent(repo);
    const meta = await gh(path);
    if (meta.private) return res.status(400).json({error:'Only public repositories are supported'});
    const commit = await gh(path + '/commits/' + encodeURIComponent(meta.default_branch));
    const sha = commit.sha;
    const tree = await gh(path + '/git/trees/' + sha + '?recursive=1');
    const unsupported = (tree.tree || []).filter(x => x.type === 'commit' || x.mode === '120000').map(x=>({path:x.path,reason:x.type === 'commit' ? 'submodule' : 'symlink'}));
    const all = (tree.tree || []).filter(x => x.type === 'blob' && allowed(x.path)).sort((a,b) => rank(a.path)-rank(b.path) || a.path.localeCompare(b.path));
    const chosen = all.slice(0,MAX_FILES), skipped = unsupported.concat(all.slice(MAX_FILES).map(x=>({path:x.path,reason:'file limit'})));
    let total = 0; const findings = [], scanned = [];
    for (const file of chosen) {
      if (file.size > MAX_FILE || total + file.size > MAX_TOTAL) { skipped.push({path:file.path,reason:'size limit'}); continue; }
      try {
        const blob = await gh(path + '/git/blobs/' + file.sha);
        if (blob.encoding !== 'base64') { skipped.push({path:file.path,reason:'unsupported encoding'}); continue; }
        const bytes = Buffer.from(blob.content.replace(/\s/g,''),'base64');
        if (bytes.includes(0)) { skipped.push({path:file.path,reason:'binary content'}); continue; }
        if (bytes.toString('utf8',0,120).startsWith('version https://git-lfs.github.com/spec/v1')) { skipped.push({path:file.path,reason:'Git LFS pointer'}); continue; }
        total += bytes.length; scanned.push(file.path);
        const lines = bytes.toString('utf8').split(/\r?\n/);
        for (let i=0;i<lines.length;i++) {
          const line = lines[i];
          for (const [category,title,rx] of RULES) if (rx.test(line)) findings.push({category,title,path:file.path,line:i+1,evidence:category === 'credentials' ? '[redacted credential-related line]' : redact(line.trim()),url:'https://github.com/'+owner+'/'+repo+'/blob/'+sha+'/'+file.path+'#L'+(i+1)});
        }
      } catch { skipped.push({path:file.path,reason:'fetch failed'}); }
    }
    const ownerInfo = await gh('/users/' + encodeURIComponent(meta.owner.login));
    const invisible = /[\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/;
    const unicodeFlags = findings.filter(f=>invisible.test(f.evidence)).length;
    return res.status(200).json({repository:meta.full_name,url:meta.html_url,commit:sha,scannedAt:new Date().toISOString(),publisher:{login:meta.owner.login,url:meta.owner.html_url,accountCreatedAt:ownerInfo.created_at,repositoryCreatedAt:meta.created_at,verifiedIdentity:false,ownerHistoryChecked:false},coverage:{candidateFiles:all.length,scannedFiles:scanned.length,scannedBytes:total,skipped,complete:!tree.truncated && skipped.length===0,treeTruncated:!!tree.truncated},findings:findings.slice(0,300),findingOverflow:Math.max(0,findings.length-300),notes:['Static patterns are clues, not proof of behavior or safety.','External dependencies and content may change independently of this commit.','No findings means no pattern matches in scanned files, not a safe plugin.'],unicodeFlags});
  } catch(e) { return res.status(e.status===404?404:502).json({error:e.status===404?'Repository not found or inaccessible':e.message}); }
};
