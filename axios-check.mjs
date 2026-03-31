#!/usr/bin/env node

/**
 * ============================================================================
 *  Axios 供应链投毒安全检查脚本 (axios-check.mjs)
 * ============================================================================
 *
 *  背景：
 *    2026-03-31，axios npm 包遭遇供应链投毒攻击（npm 账户劫持 → 注入恶意依赖）。
 *    恶意版本: axios@1.14.1 / axios@0.30.4
 *    恶意依赖: plain-crypto-js@4.2.1
 *    攻击通过 postinstall 脚本向 macOS / Windows / Linux 投放 RAT 远程木马。
 *    参考: https://www.stepsecurity.io/blog/axios-compromised-on-npm-malicious-versions-drop-remote-access-trojan
 *          https://github.com/axios/axios/issues/10590
 *
 *  功能：
 *    递归扫描指定目录下的所有 Node.js 项目，检查 axios 依赖状态，
 *    输出 Markdown 格式的安全检查报告。
 *
 *  检查项：
 *    1. package.json 中 axios 声明版本
 *    2. lock 文件中 axios 锁定版本（支持 npm / yarn / pnpm）
 *    3. node_modules 中 axios 实际安装版本
 *    4. 是否命中恶意版本 (1.14.1 / 0.30.4)
 *    5. 是否包含恶意依赖 plain-crypto-js
 *    6. 版本范围是否有被投毒风险（如 ^1.x.x 可解析到 1.14.1）
 *    7. macOS 系统 RAT 残留文件检测
 *
 * ============================================================================
 *  环境要求：Node.js >= 14（使用 ES Module，无需安装任何额外依赖）
 * ============================================================================
 *
 *  使用方式：把 axios-check.mjs 拷贝到自己的项目目录下，执行 node axios-check.mjs 即可完成检查
 *
 *    # 1. 扫描当前目录，报告输出到当前目录下的 axios-check-report.md
 *    node axios-check.mjs
 *
 *    # 2. 扫描指定目录
 *    node axios-check.mjs /path/to/your/projects
 *
 *    # 3. 扫描指定目录，并指定报告输出路径
 *    node axios-check.mjs /path/to/your/projects -o /path/to/report.md
 *
 *    # 4. 查看帮助
 *    node axios-check.mjs --help
 *
 * ============================================================================
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// ────────────────────── 恶意版本/包 常量 ──────────────────────

const MALICIOUS_AXIOS_VERSIONS = ['1.14.1', '0.30.4'];
const MALICIOUS_PKG = 'plain-crypto-js';
const SAFE_VERSIONS = { '1.x': '1.14.0', '0.x': '0.30.3' };

const SKIP_DIRS = new Set([
  'node_modules', '.git', '.next', '.nuxt', 'dist', 'build', '.output',
  '.cache', '.turbo', '.playwright-mcp', '.cursor',
]);

const MACOS_RAT_PATHS = [
  { path: '/Library/Caches/com.apple.act.mond', desc: 'macOS RAT 残留（伪装为 Apple 缓存）' },
];

const WINDOWS_RAT_PATHS = [
  { path: path.join(process.env.PROGRAMDATA || '', 'wt.exe'), desc: 'Windows RAT 残留（伪装为 Windows Terminal）' },
];

// ────────────────────── CLI 参数解析 ──────────────────────

function parseArgs() {
  const args = process.argv.slice(2);

  if (args.includes('--help') || args.includes('-h')) {
    printHelp();
    process.exit(0);
  }

  let scanDir = process.cwd();
  let outputFile = null;

  for (let i = 0; i < args.length; i++) {
    if ((args[i] === '-o' || args[i] === '--output') && args[i + 1]) {
      outputFile = path.resolve(args[i + 1]);
      i++;
    } else if (!args[i].startsWith('-')) {
      scanDir = path.resolve(args[i]);
    }
  }

  if (!outputFile) {
    outputFile = path.join(scanDir, 'axios-check-report.md');
  }

  return { scanDir, outputFile };
}

function printHelp() {
  console.log(`
╔══════════════════════════════════════════════════════════════╗
║        Axios 供应链投毒安全检查脚本 (axios-check.mjs)       ║
╚══════════════════════════════════════════════════════════════╝

用法:
  node axios-check.mjs [扫描目录] [选项]

参数:
  扫描目录              要扫描的根目录路径（默认: 当前工作目录）

选项:
  -o, --output <路径>   报告输出路径（默认: <扫描目录>/axios-check-report.md）
  -h, --help            显示此帮助信息

示例:
  node axios-check.mjs                                # 扫描当前目录
  node axios-check.mjs ./my-projects                  # 扫描 ./my-projects
  node axios-check.mjs /code -o ~/Desktop/report.md   # 扫描 /code，报告输出到桌面

检查内容:
  • 恶意 axios 版本检测 (1.14.1 / 0.30.4)
  • 恶意依赖 plain-crypto-js 检测
  • 版本范围风险评估 (^1.x.x 可能解析到恶意版本)
  • lock 文件解析（npm / yarn / pnpm）
  • node_modules 实际安装版本
  • macOS / Windows 系统 RAT 残留检测
`);
}

// ────────────────────── 文件读取工具函数 ──────────────────────

function readJsonSafe(filePath) {
  try { return JSON.parse(fs.readFileSync(filePath, 'utf-8')); }
  catch { return null; }
}

function fileExists(filePath) {
  try { return fs.existsSync(filePath); }
  catch { return false; }
}

function readFileSafe(filePath) {
  try { return fs.readFileSync(filePath, 'utf-8'); }
  catch { return null; }
}

// ────────────────────── 项目扫描 ──────────────────────

function findProjectDirs(dir, results = []) {
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); }
  catch { return results; }

  const hasPkgJson = entries.some(e => e.isFile() && e.name === 'package.json');
  if (hasPkgJson) results.push(dir);

  for (const entry of entries) {
    if (!entry.isDirectory() || SKIP_DIRS.has(entry.name) || entry.name.startsWith('.')) continue;
    findProjectDirs(path.join(dir, entry.name), results);
  }
  return results;
}

// ────────────────────── axios 版本提取 ──────────────────────

function getAxiosFromPkg(pkg) {
  if (!pkg) return null;
  return pkg.dependencies?.axios || pkg.devDependencies?.axios || null;
}

function hasPkgDep(pkg, depName) {
  if (!pkg) return false;
  return !!(pkg.dependencies?.[depName] || pkg.devDependencies?.[depName]);
}

function getAxiosVersionFromNpmLock(lockPath) {
  const lock = readJsonSafe(lockPath);
  if (!lock) return null;
  return lock.packages?.['node_modules/axios']?.version
    || lock.dependencies?.axios?.version
    || null;
}

function getAxiosVersionFromYarnLock(lockPath) {
  const content = readFileSafe(lockPath);
  if (!content) return null;
  const match = content.match(/^"?axios@[^"]*"?:\s*\n\s+version\s+"([^"]+)"/m);
  return match ? match[1] : null;
}

function getAxiosVersionFromPnpmLock(lockPath) {
  const content = readFileSafe(lockPath);
  if (!content) return null;
  const patterns = [
    /\/axios\/(\d+\.\d+\.\d+)/,
    /axios@(\d+\.\d+\.\d+)/,
    /'axios':\s*\n\s+.*?version:\s+'?(\d+\.\d+\.\d+)/m,
  ];
  for (const p of patterns) {
    const m = content.match(p);
    if (m) return m[1];
  }
  return null;
}

function lockContainsMaliciousPkg(lockPath) {
  const content = readFileSafe(lockPath);
  if (!content) return false;
  return content.includes(MALICIOUS_PKG);
}

function getInstalledAxiosVersion(projectDir) {
  const axiosPkg = readJsonSafe(path.join(projectDir, 'node_modules', 'axios', 'package.json'));
  return axiosPkg?.version || null;
}

function hasInstalledMaliciousPkg(projectDir) {
  return fileExists(path.join(projectDir, 'node_modules', MALICIOUS_PKG));
}

// ────────────────────── semver 版本范围风险判断 ──────────────────────

function versionRangeCouldResolveTo(range, maliciousVersion) {
  if (!range) return false;
  if (range === maliciousVersion) return true;
  if (range === 'latest' || range === '*') return true;

  const cleaned = range.replace(/^[~^>=<\s]+/, '');
  const parts = cleaned.split('.').map(Number);
  const rMajor = parts[0] ?? 0;
  const rMinor = parts[1] ?? 0;
  const rPatch = parts[2] ?? 0;
  const [mMajor, mMinor, mPatch] = maliciousVersion.split('.').map(Number);

  if (range.startsWith('^')) {
    if (rMajor !== mMajor) return false;
    // ^0.x.y 在 semver 中只允许 patch 升级：>=0.x.y <0.(x+1).0
    if (rMajor === 0) {
      if (rMinor !== mMinor) return false;
      return rPatch <= mPatch;
    }
    // ^1.x.y 允许 minor+patch 升级：>=1.x.y <2.0.0
    if (rMinor > mMinor) return false;
    if (rMinor === mMinor) return rPatch <= mPatch;
    return true;
  }

  if (range.startsWith('~')) {
    return rMajor === mMajor && rMinor === mMinor && rPatch <= mPatch;
  }

  if (range.startsWith('>=')) {
    if (rMajor < mMajor) return true;
    if (rMajor === mMajor && rMinor < mMinor) return true;
    if (rMajor === mMajor && rMinor === mMinor && rPatch <= mPatch) return true;
    return false;
  }

  return false;
}

function rangeIsMaliciousRisk(range) {
  return MALICIOUS_AXIOS_VERSIONS.some(mv => versionRangeCouldResolveTo(range, mv));
}

// ────────────────────── 单项目检查 ──────────────────────

function checkProject(projectDir, rootDir) {
  const pkg = readJsonSafe(path.join(projectDir, 'package.json'));
  const axiosRange = getAxiosFromPkg(pkg);
  const hasAxios = !!axiosRange;
  const hasMaliciousPkgInPkg = hasPkgDep(pkg, MALICIOUS_PKG);

  let lockType = null;
  let axiosLocked = null;
  let maliciousPkgInLock = false;

  const lockChecks = [
    { file: 'package-lock.json', type: 'npm', parser: getAxiosVersionFromNpmLock },
    { file: 'yarn.lock', type: 'yarn', parser: getAxiosVersionFromYarnLock },
    { file: 'pnpm-lock.yaml', type: 'pnpm', parser: getAxiosVersionFromPnpmLock },
  ];

  for (const lc of lockChecks) {
    const lockPath = path.join(projectDir, lc.file);
    if (fileExists(lockPath)) {
      lockType = lc.type;
      axiosLocked = lc.parser(lockPath);
      maliciousPkgInLock = lockContainsMaliciousPkg(lockPath);
      break;
    }
  }

  const installedVersion = getInstalledAxiosVersion(projectDir);
  const installedMaliciousPkg = hasInstalledMaliciousPkg(projectDir);

  const isMaliciousLocked = !!axiosLocked && MALICIOUS_AXIOS_VERSIONS.includes(axiosLocked);
  const isMaliciousInstalled = !!installedVersion && MALICIOUS_AXIOS_VERSIONS.includes(installedVersion);
  const rangeRisky = rangeIsMaliciousRisk(axiosRange);

  const hasProblem = isMaliciousLocked || isMaliciousInstalled || hasMaliciousPkgInPkg
    || maliciousPkgInLock || installedMaliciousPkg || rangeRisky;

  const relPath = path.relative(rootDir, projectDir);
  const group = relPath.split(path.sep)[0] || 'root';

  return {
    path: relPath,
    group,
    hasAxios,
    axiosRange: axiosRange || '-',
    lockType: lockType || '-',
    axiosLocked: axiosLocked || '-',
    installedVersion: installedVersion || '-',
    hasMaliciousPkgInPkg,
    maliciousPkgInLock,
    installedMaliciousPkg,
    isMaliciousLocked,
    isMaliciousInstalled,
    rangeRisky,
    hasProblem,
  };
}

// ────────────────────── 系统 RAT 残留检测 ──────────────────────

function checkSystemResiduals() {
  const platform = process.platform;
  const checks = platform === 'win32' ? WINDOWS_RAT_PATHS : MACOS_RAT_PATHS;
  return checks.map(c => ({ ...c, exists: fileExists(c.path) }));
}

// ────────────────────── 终端彩色输出 ──────────────────────

const C = {
  red: (s) => `\x1b[31m${s}\x1b[0m`,
  green: (s) => `\x1b[32m${s}\x1b[0m`,
  yellow: (s) => `\x1b[33m${s}\x1b[0m`,
  cyan: (s) => `\x1b[36m${s}\x1b[0m`,
  bold: (s) => `\x1b[1m${s}\x1b[0m`,
  dim: (s) => `\x1b[2m${s}\x1b[0m`,
};

// ────────────────────── 报告生成 ──────────────────────

function generateReport(results, scanDir) {
  const now = new Date().toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai' });
  const axiosProjects = results.filter(r => r.hasAxios);
  const problemProjects = results.filter(r => r.hasProblem);
  const systemChecks = checkSystemResiduals();

  const groups = {};
  for (const r of results) {
    if (!groups[r.group]) groups[r.group] = [];
    groups[r.group].push(r);
  }

  let md = '';

  // ── 标题 ──
  md += `# Axios 供应链投毒安全检查报告\n\n`;
  md += `> **检查时间**: ${now}  \n`;
  md += `> **扫描目录**: \`${scanDir}\`  \n`;
  md += `> **Node 版本**: \`${process.version}\`  \n`;
  md += `> **操作系统**: \`${process.platform} ${process.arch}\`\n\n`;

  // ── 事件背景 ──
  md += `## 事件背景\n\n`;
  md += `2026年3月31日，axios npm 包遭遇供应链投毒攻击。`;
  md += `攻击者劫持了维护者 npm 账户，发布了包含远程访问木马（RAT）的恶意版本。\n\n`;
  md += `| 项目 | 详情 |\n`;
  md += `|------|------|\n`;
  md += `| 恶意版本 | \`axios@1.14.1\`、\`axios@0.30.4\` |\n`;
  md += `| 恶意依赖 | \`plain-crypto-js@4.2.1\` |\n`;
  md += `| 安全版本 | 1.x → \`1.14.0\`，0.x → \`0.30.3\` |\n`;
  md += `| C2 服务器 | \`sfrclak.com\` (IP: \`142.11.206.73\`) |\n`;
  md += `| 参考链接 | [StepSecurity 报告](https://www.stepsecurity.io/blog/axios-compromised-on-npm-malicious-versions-drop-remote-access-trojan) \\| [GitHub Issue #10590](https://github.com/axios/axios/issues/10590) |\n\n`;

  // ── 标记说明 ──
  md += `## 标记说明\n\n`;
  md += `| 标记 | 含义 |\n`;
  md += `|------|------|\n`;
  md += `| ✅ | 通过，无风险 |\n`;
  md += `| ⁉️ | 有问题，需要处理 |\n\n`;

  // ── 汇总 ──
  md += `## 汇总统计\n\n`;
  md += `| 指标 | 数量 |\n`;
  md += `|------|------|\n`;
  md += `| 扫描项目总数 | ${results.length} |\n`;
  md += `| 直接依赖 axios 的项目 | ${axiosProjects.length} |\n`;
  md += `| 存在风险的项目 | ${problemProjects.length} |\n`;
  md += `| 未使用 axios 的项目 | ${results.length - axiosProjects.length} |\n\n`;

  // ── 系统残留检测 ──
  md += `## 系统残留检测\n\n`;
  md += `| 检查项 | 路径 | 状态 |\n`;
  md += `|--------|------|------|\n`;
  for (const sc of systemChecks) {
    md += `| ${sc.desc} | \`${sc.path}\` | ${sc.exists ? '⁉️ **已发现，请立即处理！**' : '✅ 未发现'} |\n`;
  }
  md += `\n`;

  // ── 按目录分组输出详情 ──
  for (const [group, items] of Object.entries(groups).sort()) {
    const axiosItems = items.filter(i => i.hasAxios);
    const nonAxiosItems = items.filter(i => !i.hasAxios);

    md += `## ${group}/\n\n`;

    if (axiosItems.length > 0) {
      md += `### 使用 axios 的项目 (${axiosItems.length})\n\n`;
      md += `| 项目路径 | 声明版本 | 锁定版本 | 安装版本 | 包管理器 | 恶意版本 | plain-crypto-js | 版本范围风险 | 综合 |\n`;
      md += `|----------|----------|----------|----------|----------|----------|-----------------|-------------|------|\n`;

      for (const item of axiosItems.sort((a, b) => a.path.localeCompare(b.path))) {
        const malicious = (item.isMaliciousLocked || item.isMaliciousInstalled) ? '⁉️ 命中' : '✅ 安全';
        const plainCrypto = (item.hasMaliciousPkgInPkg || item.maliciousPkgInLock || item.installedMaliciousPkg)
          ? '⁉️ 发现' : '✅ 无';
        const rangeStatus = item.rangeRisky ? '⁉️ 可能命中' : '✅ 安全';
        const overall = item.hasProblem ? '⁉️' : '✅';

        md += `| \`${item.path}\` | \`${item.axiosRange}\` | \`${item.axiosLocked}\` | \`${item.installedVersion}\` | ${item.lockType} | ${malicious} | ${plainCrypto} | ${rangeStatus} | ${overall} |\n`;
      }
      md += `\n`;
    }

    if (nonAxiosItems.length > 0) {
      md += `<details>\n<summary>未直接依赖 axios 的项目 (${nonAxiosItems.length}) — 点击展开</summary>\n\n`;
      md += `| 项目路径 | 包管理器 | lock 中有 axios | plain-crypto-js | 综合 |\n`;
      md += `|----------|----------|-----------------|-----------------|------|\n`;

      for (const item of nonAxiosItems.sort((a, b) => a.path.localeCompare(b.path))) {
        const lockHasAxios = item.axiosLocked !== '-' ? '是' : '否';
        const plainCrypto = (item.maliciousPkgInLock || item.installedMaliciousPkg) ? '⁉️ 发现' : '✅ 无';
        const overall = item.hasProblem ? '⁉️' : '✅';

        md += `| \`${item.path}\` | ${item.lockType} | ${lockHasAxios} | ${plainCrypto} | ${overall} |\n`;
      }
      md += `\n</details>\n\n`;
    }
  }

  // ── 风险项目清单 ──
  if (problemProjects.length > 0) {
    md += `## ⁉️ 需要处理的项目清单\n\n`;
    md += `以下项目检测到风险，建议立即处理：\n\n`;
    for (const p of problemProjects.sort((a, b) => a.path.localeCompare(b.path))) {
      const reasons = [];
      if (p.isMaliciousLocked) reasons.push('lock 锁定了恶意版本');
      if (p.isMaliciousInstalled) reasons.push('node_modules 已安装恶意版本');
      if (p.hasMaliciousPkgInPkg) reasons.push('package.json 包含 plain-crypto-js');
      if (p.maliciousPkgInLock) reasons.push('lock 文件包含 plain-crypto-js');
      if (p.installedMaliciousPkg) reasons.push('node_modules 中存在 plain-crypto-js');
      if (p.rangeRisky) reasons.push(`版本范围 \`${p.axiosRange}\` 可能解析到恶意版本`);
      md += `- ⁉️ \`${p.path}\` — ${reasons.join('；')}\n`;
    }
    md += `\n`;
  }

  // ── 修复建议 ──
  md += `## 修复建议\n\n`;

  md += `### 1. 立即降级到安全版本\n\n`;
  md += '```bash\n';
  md += `# 检查当前 axios 版本\nnpm list axios\n\n`;
  md += `# 1.x 用户\nnpm install axios@1.14.0\n\n`;
  md += `# 0.x 用户\nnpm install axios@0.30.3\n`;
  md += '```\n\n';

  md += `### 2. 在 package.json 中锁定安全版本（防止再次拉到恶意版本）\n\n`;
  md += '```json\n';
  md += `{\n  "overrides": { "axios": "1.14.0" },\n  "resolutions": { "axios": "1.14.0" }\n}\n`;
  md += '```\n\n';

  md += `### 3. 阻断 C2 服务器通信\n\n`;
  md += '```bash\n';
  md += `# macOS / Linux — 通过 hosts 阻断\necho "0.0.0.0 sfrclak.com" | sudo tee -a /etc/hosts\n\n`;
  md += `# Linux — 通过 iptables 阻断\nsudo iptables -A OUTPUT -d 142.11.206.73 -j DROP\n`;
  md += '```\n\n';

  md += `### 4. 检查系统残留\n\n`;
  md += '```bash\n';
  md += `# macOS\nls -la /Library/Caches/com.apple.act.mond\n\n`;
  md += `# Windows (PowerShell)\nTest-Path "$env:PROGRAMDATA\\wt.exe"\nTest-Path "$env:TEMP\\6202033.ps1"\n\n`;
  md += `# Linux\nls -la /tmp/ld.py\n`;
  md += '```\n\n';

  md += `### 5. 如检测到感染，立即轮换以下凭证\n\n`;
  md += `- npm 访问令牌\n- GitHub OAuth 令牌 / SSH 密钥\n- 云服务 API 密钥（AWS、Azure、GCP 等）\n- 数据库连接凭证\n\n`;

  md += `---\n\n`;
  md += `*本报告由 \`axios-check.mjs\` 自动生成 | 使用方式: \`node axios-check.mjs [扫描目录] [-o 报告路径]\`*\n`;

  return md;
}

// ────────────────────── 终端结果打印 ──────────────────────

function printSummary(results, outputFile) {
  const total = results.length;
  const withAxios = results.filter(r => r.hasAxios).length;
  const problems = results.filter(r => r.hasProblem);
  const systemChecks = checkSystemResiduals();

  console.log('');
  console.log(C.bold('╔══════════════════════════════════════════════════════════════╗'));
  console.log(C.bold('║            Axios 供应链投毒安全检查 — 结果摘要              ║'));
  console.log(C.bold('╚══════════════════════════════════════════════════════════════╝'));
  console.log('');
  console.log(`  ${C.cyan('扫描项目总数')}  ${total}`);
  console.log(`  ${C.cyan('依赖 axios')}    ${withAxios}`);
  console.log(`  ${C.cyan('存在风险')}      ${problems.length > 0 ? C.red(problems.length + ' ⁉️') : C.green('0 ✅')}`);
  console.log('');

  for (const sc of systemChecks) {
    if (sc.exists) {
      console.log(C.red(`  ⚠️  发现系统残留: ${sc.path}`));
      console.log(C.red(`      ${sc.desc} — 请立即处理！`));
    }
  }

  if (problems.length > 0) {
    console.log(C.yellow('  需要处理的项目:'));
    for (const p of problems) {
      console.log(C.red(`    ⁉️  ${p.path}`) + C.dim(` (${p.axiosRange})`));
    }
    console.log('');
  } else {
    console.log(C.green('  ✅ 所有项目均未发现恶意 axios 版本'));
    console.log('');
  }

  console.log(`  ${C.cyan('报告已输出到')}: ${outputFile}`);
  console.log('');
}

// ────────────────────── 主流程 ──────────────────────

const { scanDir, outputFile } = parseArgs();

if (!fileExists(scanDir)) {
  console.error(C.red(`错误: 扫描目录不存在: ${scanDir}`));
  process.exit(1);
}

console.log('');
console.log(C.bold('Axios 供应链投毒安全检查'));
console.log(C.dim(`扫描目录: ${scanDir}`));
console.log(C.dim(`报告输出: ${outputFile}`));
console.log('');
console.log('正在扫描项目...');

const projectDirs = findProjectDirs(scanDir);
console.log(`发现 ${C.cyan(projectDirs.length)} 个项目，正在逐一检查...`);

const results = projectDirs.map((dir, i) => {
  if ((i + 1) % 50 === 0) console.log(C.dim(`  已检查 ${i + 1}/${projectDirs.length}...`));
  return checkProject(dir, scanDir);
});

console.log('检查完成，正在生成报告...');

const report = generateReport(results, scanDir);
fs.writeFileSync(outputFile, report, 'utf-8');

printSummary(results, outputFile);
