/**
 * Real-Time Open Source Vulnerability (OSV.dev) Dependency Scanner.
 * LLMs have training cutoffs and hallucinate CVE IDs; OSV.dev queries live ground-truth
 * vulnerability advisories (GHSA, CVE, PySec) across pinned npm & Python dependencies.
 */

const MAX_DEPS = 50;

function cleanSemver(raw) {
  const m = String(raw || '').match(/(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/);
  return m ? m[1] : '';
}

export function extractDependenciesFromFiles(rawFiles = []) {
  const deps = [];
  const seen = new Set();

  const add = (ecosystem, name, version, sourceFile) => {
    const ver = cleanSemver(version);
    if (!name || !ver) return;
    const key = `${ecosystem}:${name}@${ver}`;
    if (seen.has(key) || deps.length >= MAX_DEPS) return;
    seen.add(key);
    deps.push({ ecosystem, name, version: ver, sourceFile });
  };

  // Prefer pinned versions in package-lock.json when present
  const pkgLock = rawFiles.find((f) => /(?:^|\/)package-lock\.json$/i.test(f.path));
  if (pkgLock) {
    try {
      const parsed = JSON.parse(pkgLock.content);
      if (parsed.packages && typeof parsed.packages === 'object') {
        for (const [pkgPath, info] of Object.entries(parsed.packages)) {
          if (!pkgPath || !info?.version) continue;
          const m = pkgPath.match(/node_modules\/((?:@[^/]+\/)?[^/]+)$/);
          if (m) add('npm', m[1], info.version, pkgLock.path);
        }
      }
    } catch { /* ignore malformed lockfile */ }
  }

  // Fallback / supplement with direct dependencies in package.json
  const pkgJson = rawFiles.find((f) => /(?:^|\/)package\.json$/i.test(f.path));
  if (pkgJson) {
    try {
      const parsed = JSON.parse(pkgJson.content);
      for (const [name, ver] of Object.entries(parsed.dependencies || {})) {
        add('npm', name, ver, pkgJson.path);
      }
    } catch { /* ignore */ }
  }

  // Python pinned dependencies in requirements.txt
  const reqTxt = rawFiles.find((f) => /(?:^|\/)requirements\.txt$/i.test(f.path));
  if (reqTxt) {
    for (const line of String(reqTxt.content || '').split('\n')) {
      const m = line.trim().match(/^([A-Za-z0-9_.-]+)\s*==\s*([0-9][0-9A-Za-z.-]*)/);
      if (m) add('PyPI', m[1], m[2], reqTxt.path);
    }
  }

  return deps;
}

export async function queryOsvDependencies(rawFiles = []) {
  if (process.env.DISABLE_OSV_CHECK === '1') return [];
  const deps = extractDependenciesFromFiles(rawFiles);
  if (!deps.length) return [];

  try {
    const res = await fetch('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': 'ShipSweep-OSV/0.2' },
      body: JSON.stringify({
        queries: deps.map((d) => ({
          version: d.version,
          package: { name: d.name, ecosystem: d.ecosystem },
        })),
      }),
      signal: AbortSignal.timeout(4000),
    });
    if (!res.ok) return [];
    const data = await res.json();
    const results = Array.isArray(data?.results) ? data.results : [];
    const findings = [];

    for (let i = 0; i < results.length && i < deps.length; i++) {
      const vulns = results[i]?.vulns;
      if (!Array.isArray(vulns) || !vulns.length) continue;
      const dep = deps[i];
      const top = vulns[0];
      const vulnId = top.id || 'OSV-VULN';
      const countExtra = vulns.length > 1 ? ` (+${vulns.length - 1} more)` : '';
      findings.push({
        id: `cve-osv:${dep.ecosystem}:${dep.name}:${dep.version}`,
        severity: vulns.length >= 2 ? 'high' : 'medium',
        category: 'supply-chain',
        ruleId: 'cve-osv',
        title: `Known Live CVE in Dependency: ${dep.name}@${dep.version} (${vulnId}${countExtra})`,
        file: dep.sourceFile,
        line: 1,
        match: `${dep.name}@${dep.version} -> ${vulnId}`,
        snippet: `   1 | Package: ${dep.ecosystem} ${dep.name}@${dep.version}\n   2 | Advisory: https://osv.dev/vulnerability/${vulnId} (${vulns.length} active advisory${vulns.length === 1 ? '' : 's'})`,
        autoFixable: false,
        advice: `Upgrade ${dep.name} to the latest patched release and inspect https://osv.dev/vulnerability/${vulnId}.`,
      });
      if (findings.length >= 12) break;
    }
    return findings;
  } catch {
    // Graceful non-blocking fallback if OSV.dev is unreachable
    return [];
  }
}
