#!/usr/bin/env node
/**
 * dsh-sign —— 生成插件市场索引（format 1）。
 *
 * 为什么需要脚本：market index 里的 `version`、`publishTimestamp`、`source.commit`
 * 必须和仓库真实状态一致，手写迟早会漂移——版本号升了但索引还指旧 commit，
 * 用户装到的就是上一版。所以索引由脚本从 package.json 与 git HEAD 生成，
 * 发布流程固定成「改版本 → npm run market → 提交 → push」。
 *
 * 依赖为零（纯 Node 内置），因为它要在任何 checkout 里都能跑。
 *
 * 校验：设置 `DSH_MARKET_INDEX_VALIDATOR` 为 @deepseek-ai/dsh-plugin-market-index
 * 的 lib/index.js 路径时，脚本会用 DSH 自己的校验器跑一遍再落盘：
 *
 *   DSH_MARKET_INDEX_VALIDATOR=/path/to/lib/index.js npm run market
 *
 * 用法：
 *   node scripts/make-index.mjs            # 写 index.json
 *   node scripts/make-index.mjs --check    # 只校验现有 index.json 是否与仓库一致
 */
import { execFileSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)))
const indexPath = path.join(root, 'index.json')
const checkOnly = process.argv.includes('--check')

/**
 * 索引里的展示文案。
 *
 * 单独放成常量而不是从 package.json 的 description 取，是因为市场要中英双语，
 * 而 package.json 只有一段英文。
 */
const COPY = {
  index: {
    title: { en: "TasoHower's DSH plugins", zh: 'TasoHower 的 DSH 插件' },
    description: {
      en: 'Plugins published by TasoHower.',
      zh: 'TasoHower 发布的 DSH 插件。',
    },
  },
  plugin: {
    title: { en: 'Secrets vault', zh: '密钥箱' },
    description: {
      en: 'Encrypted local vault for passwords, tokens and keys, with a per-entry agent access policy (automatic, needs approval, or refused) and Touch ID confirmation for sensitive reads.',
      zh: '本地加密的密码、令牌与私钥仓库，逐条设置 agent 权限（自动取用 / 需要批准 / 禁止）；敏感操作要 Touch ID 或登录密码确认。',
    },
    keywords: ['secrets', 'vault', 'password-manager', 'credentials', 'keychain'],
  },
  /** 索引声明的分类；id 必须与市场已有分类一致才能显示成正式名称。 */
  categories: {
    security: { title: { en: 'Security & Permissions', zh: '安全与权限' } },
  },
  /** 声明支持的 DSH 版本：填实际验证过的下界，不虚报。 */
  enginesDsh: '>=0.2.2-0',
}

/** 跑一条 git 命令并返回去换行输出。 */
function git(args) {
  return execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim()
}

/** 从 package.json / git 收集生成索引所需的真实事实。 */
function facts() {
  const pkg = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8'))
  const repoUrl = typeof pkg.repository === 'string' ? pkg.repository : pkg.repository?.url
  if (typeof repoUrl !== 'string' || repoUrl === '') {
    throw new Error('package.json 缺少 repository，索引无法指向源码')
  }
  // https://github.com/o/r.git 与 https://github.com/o/r 都要归一成不带 .git 的形状
  const url = repoUrl.replace(/\.git$/u, '').replace(/^git\+/u, '')
  if (!/^https:\/\/github\.com\/[^/]+/u.test(url)) {
    throw new Error(`repository 必须是 https://github.com/... 形状，实际是 ${url}`)
  }
  const commit = git(['rev-parse', 'HEAD'])
  if (!/^[0-9a-f]{40}$/u.test(commit)) throw new Error(`git rev-parse HEAD 返回了非预期的值：${commit}`)
  // 用提交时间当 publishTimestamp：它是「这版代码什么时候落地」的真实答案。
  const publishTimestamp = Number.parseInt(git(['show', '-s', '--format=%ct', 'HEAD']), 10)
  if (!Number.isInteger(publishTimestamp) || publishTimestamp <= 0) {
    throw new Error(`无法从 git 取得提交时间：${String(publishTimestamp)}`)
  }
  return { pkg, url, commit, publishTimestamp }
}

/** 组装 format 1 文档。 */
function buildIndex({ pkg, url, commit, publishTimestamp }) {
  return {
    format: 1,
    title: COPY.index.title,
    description: COPY.index.description,
    metadata: { categories: COPY.categories },
    plugins: [
      {
        name: pkg.name,
        title: COPY.plugin.title,
        description: COPY.plugin.description,
        ...(typeof pkg.author === 'string' && pkg.author !== '' ? { author: pkg.author } : {}),
        ...(typeof pkg.homepage === 'string' && pkg.homepage !== '' ? { homepage: pkg.homepage } : { homepage: url }),
        repository: { url },
        // 相对引用会按索引自身的 URL 解析，所以换托管地址也不必改这里。
        icon: 'icon.svg',
        metadata: {
          category: 'security',
          keywords: COPY.plugin.keywords,
          labels: [],
          sortKeys: {},
        },
        versions: [
          {
            version: pkg.version,
            publishTimestamp,
            source: { type: 'git', url, commit },
            engines: { dsh: COPY.enginesDsh },
          },
        ],
      },
    ],
  }
}

/**
 * 用 DSH 自己的校验器验证。
 *
 * 校验器是插件市场的权威规则，本地复刻一份没有意义；所以只在调用方给出路径时
 * 才动态导入，并且把 install spec 一并打印出来，便于人工核对条目能被装成什么。
 */
async function validate(index) {
  const validatorPath = process.env.DSH_MARKET_INDEX_VALIDATOR
  if (typeof validatorPath !== 'string' || validatorPath === '') {
    console.log('（跳过校验：未设置 DSH_MARKET_INDEX_VALIDATOR）')
    return
  }
  const { parseMarketIndex, marketInstallTarget } = await import(validatorPath)
  const indexUrl = `https://cdn.jsdelivr.net/gh/${index.plugins[0].repository.url.replace('https://github.com/', '')}@main/index.json`
  const parsed = parseMarketIndex(index, indexUrl)
  for (const plugin of parsed.plugins) {
    for (const version of plugin.versions) {
      const target = marketInstallTarget(plugin.name, version)
      console.log(`✓ 校验通过：${plugin.name}@${version.version}`)
      console.log(`  install: ${target.spec}${target.registry === undefined ? '' : `（registry ${target.registry}）`}`)
    }
    if (plugin.icon !== undefined) console.log(`  icon:    ${plugin.icon}`)
  }
}

const current = facts()
const index = buildIndex(current)

if (checkOnly) {
  // 只比对，不写盘：CI 或发布前用来发现「改了版本却忘了重新生成索引」。
  //
  // 注意这里**不能**要求索引里的 commit 等于 HEAD。发布顺序是「先提交代码、
  // 再生成索引、最后提交索引」，所以索引指向的是代码那次提交，而提交 index.json
  // 本身会让 HEAD 前移一位——拿 HEAD 去比会永远不一致。真正该验的是三件事：
  //   1. 版本号与 package.json 一致；
  //   2. 索引指向的 commit 真实存在，且是 HEAD 的祖先（不是未来或不存在的提交）；
  //   3. 仓库地址一致。
  let existing
  try {
    existing = JSON.parse(readFileSync(indexPath, 'utf8'))
  } catch {
    console.error('✗ index.json 不存在或不是合法 JSON，请先运行 npm run market')
    process.exit(1)
  }
  const problems = []
  const plugin = existing.plugins?.[0]
  const version = plugin?.versions?.[0]
  if (plugin?.name !== current.pkg.name) {
    problems.push(`包名不一致：index=${String(plugin?.name)} package.json=${current.pkg.name}`)
  }
  if (version?.version !== current.pkg.version) {
    problems.push(`版本号不一致：index=${String(version?.version)} package.json=${current.pkg.version}（请运行 npm run market）`)
  }
  if (version?.source?.type !== 'git' || version?.source?.url !== current.url) {
    problems.push(`source 不一致：期望 { type: git, url: ${current.url} }`)
  }
  const commit = version?.source?.commit
  if (typeof commit !== 'string' || !/^[0-9a-f]{40}$/u.test(commit)) {
    problems.push(`commit 不是 40 位小写十六进制：${String(commit)}`)
  } else {
    // 这个 commit 必须真的在仓库里，并且是当前 HEAD 的祖先——否则装的人会拿到
    // 一个不存在、或还没进入主线的提交。
    try {
      execFileSync('git', ['cat-file', '-t', commit], { cwd: root, stdio: 'pipe' })
    } catch {
      problems.push(`commit ${commit} 在本仓库不存在`)
    }
    try {
      execFileSync('git', ['merge-base', '--is-ancestor', commit, 'HEAD'], { cwd: root, stdio: 'pipe' })
    } catch {
      problems.push(`commit ${commit} 不是 HEAD(${current.commit.slice(0, 7)}) 的祖先`)
    }
  }
  if (problems.length > 0) {
    console.error('✗ index.json 与仓库不一致：')
    for (const problem of problems) console.error(`  - ${problem}`)
    process.exit(1)
  }
  console.log(`✓ index.json 与仓库一致（${plugin.name}@${version.version} @ ${commit.slice(0, 7)}）`)
  await validate(index)
  process.exit(0)
}

await validate(index)
writeFileSync(indexPath, `${JSON.stringify(index, null, 2)}\n`, 'utf8')
console.log(`✓ 已写入 ${path.relative(process.cwd(), indexPath)}（${index.plugins[0].name}@${index.plugins[0].versions[0].version} @ ${current.commit.slice(0, 7)}）`)
