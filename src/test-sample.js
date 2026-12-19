import { runPipeline } from './pipeline.js';
import { SAMPLE_REPO_FILES } from './sampleRepo.js';

const { report, artifacts } = await runPipeline(SAMPLE_REPO_FILES, {
  projectName: 'vibe-saas-demo',
  stripComments: true,
  keepDocstrings: true,
  keepTodos: true,
  stripConsole: true,
  stripDebugger: true,
  fixGitignore: true,
  minify: true,
});

console.log('Stacks:', report.meta.stacks);
console.log('Files scanned:', report.meta.filesScanned, '| LOC:', report.meta.totalLoc);
console.log('Score:', report.score, '/ 100 —', report.grade);
console.log('Severity counts:', report.countsBySeverity);
console.log('Comment stats:', report.commentStats);
console.log('Unused deps:', report.unusedDeps);
console.log(
  `Sizes: ${report.sizeStats.originalBytes}B -> clean ${report.sizeStats.cleanedBytes}B (-${report.sizeStats.savedCleanPct}%) -> min ${report.sizeStats.minifiedBytes}B (-${report.sizeStats.savedMinPct}%)`
);
console.log(
  `AI budget: ${report.aiBudget.snippetTokens} tokens vs ${report.aiBudget.wholeRepoTokens} whole-repo (${report.aiBudget.tokenSavingsPct}% saved, ~$${report.aiBudget.estimatedCostUsd})`
);
console.log(
  `Artifacts: cleanZip=${artifacts.cleanZipBuffer.length}B minZip=${artifacts.minifiedZipBuffer.length}B patch=${artifacts.patchText.length}B`
);
