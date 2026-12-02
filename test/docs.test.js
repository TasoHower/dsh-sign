/**
 * dsh-sign —— 文档与代码的一致性检查。
 *
 * 文档最容易烂掉的方式不是写错，而是**悄悄和代码失去联系**：审计动作名改了但文档没改、
 * README 链到了不存在的文件、详情页文档被塞进正文破坏了插件详情契约。
 *
 * 这里只查「能机器判定的那部分」，判断不了的部分（描述是否说清了、有没有夸大）留给人。
 *
 * 运行：node test/docs.test.js
 */
import assert from 'node:assert/strict'
import { readFileSync, existsSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)))
const read = (relative) => readFileSync(path.join(root, relative), 'utf8')

let failures = 0
async function test(name, body) {
  try {
    await body()
    console.log(`  ok   ${name}`)
  } catch (error) {
    failures += 1
    console.error(`  FAIL ${name}`)
    console.error(`       ${error instanceof Error ? error.stack : String(error)}`)
  }
}

/** 源码全文，用于核对文档里引用的标识符是否真实存在。 */
const SOURCE = ['index.js', 'lib/access.js', 'lib/store.js', 'lib/tools.js', 'lib/routes.js', 'lib/sysauth.js']
  .map((file) => read(file))
  .join('\n')

await test('README 里链接的文档都存在', () => {
  const readme = read('README.md')
  // 只取相对链接指向 docs/ 的那些
  const links = [...readme.matchAll(/\]\((docs\/[^)#]+)\)/g)].map((m) => m[1])
  assert.ok(links.length >= 2, `README 里应有指向 docs/ 的链接，实际 ${links.length} 个`)
  for (const link of links) {
    assert.ok(existsSync(path.join(root, link)), `README 链到不存在的文件：${link}`)
  }
})

await test('两份核心文档都在', () => {
  for (const file of ['docs/SECURITY.md', 'docs/DEVLOG.md']) {
    assert.ok(existsSync(path.join(root, file)), `缺少 ${file}`)
    assert.ok(read(file).length > 1000, `${file} 内容过短，可能没写`)
  }
})

await test('插件详情文档仍然是「只有一行图片」（这是 DSH 的详情页契约）', () => {
  // plugin-details 要求 meta.detail 指向的文档只含一张图。一旦有人往里写正文，
  // 插件详情页就会变成「一篇文章 + 一张图」，不符合契约。
  for (const file of ['docs/DETAIL.md', 'docs/DETAIL.en.md']) {
    const lines = read(file).split('\n').filter((line) => line.trim() !== '')
    assert.equal(lines.length, 1, `${file} 应只有一行，实际 ${lines.length} 行有内容`)
    assert.match(lines[0], /^!\[[^\]]+\]\([^)]+\)$/u, `${file} 那一行必须是图片引用：${lines[0]}`)
    const image = lines[0].match(/\(([^)]+)\)/u)[1]
    assert.ok(existsSync(path.join(root, 'docs', image)), `${file} 引用的图片不存在：${image}`)
  }
})

await test('locale 的 meta.detail 都指向存在且合规的文档', () => {
  for (const locale of ['locale/zh.json', 'locale/en.json']) {
    const detail = JSON.parse(read(locale)).meta.detail
    assert.ok(existsSync(path.join(root, detail)), `${locale} 的 meta.detail 指向不存在的文件：${detail}`)
    const lines = read(detail).split('\n').filter((line) => line.trim() !== '')
    assert.equal(lines.length, 1, `${locale} 指向的 ${detail} 必须只有一行图片`)
  }
})

await test('SECURITY.md 列出的审计动作名都在源码里真实存在', () => {
  const security = read('docs/SECURITY.md')
  // 审计一节里那一段「动作名」代码块
  const block = security.match(/```\n([a-z][\s\S]*?)```/u)
  assert.ok(block !== null, 'SECURITY.md 里没找到审计动作名代码块')
  const names = [...block[1].matchAll(/[a-z]+(?:\.(?:[a-z]+))+/g)].map((m) => m[0])
  assert.ok(names.length >= 10, `解析出的动作名太少（${names.length}），文档结构可能变了`)
  for (const name of names) {
    assert.ok(
      SOURCE.includes(`'${name}'`),
      `文档写了审计动作 ${name}，但源码里没有这个字符串——文档与实现脱节了`,
    )
  }
})

await test('DEVLOG.md 引用的提交都真实存在', () => {
  const devlog = read('docs/DEVLOG.md')
  const hashes = [...devlog.matchAll(/`([0-9a-f]{7,40})`/g)].map((m) => m[1])
  assert.ok(hashes.length >= 5, `DEVLOG 里引用的提交太少（${hashes.length}），可能没写清历史`)
  for (const hash of new Set(hashes)) {
    assert.doesNotThrow(
      () => execFileSync('git', ['cat-file', '-t', hash], { cwd: root, stdio: 'pipe' }),
      `DEVLOG 引用了不存在的提交 ${hash}`,
    )
  }
})

await test('SECURITY.md 的加固清单可执行，不是空话', () => {
  const security = read('docs/SECURITY.md')
  const checks = [...security.matchAll(/- \[ \] (.*)/g)].map((m) => m[1].trim())
  assert.ok(checks.length >= 5, `加固清单至少要 5 条可执行项，实际 ${checks.length}`)
  for (const item of checks) {
    assert.ok(item.length > 0, '加固清单里不能有空项')
  }
})

if (failures > 0) {
  console.error(`\n${failures} 个用例失败`)
  process.exitCode = 1
} else {
  console.log('\n全部用例通过')
}
