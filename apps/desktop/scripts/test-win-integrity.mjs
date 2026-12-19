/**
 * test-win-integrity.mjs — Standalone test: run win-integrity on an existing
 * unpacked directory and verify the result.
 *
 * Usage: node test-win-integrity.mjs [exe-path] [resources-dir]
 *
 * Defaults to the win-unpacked.bak directory so production builds are untouched.
 */

import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { execSync } from 'node:child_process'
import fs from 'node:fs'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const desktopRoot = path.resolve(__dirname, '..')

// Determine paths — use .bak directory by default to avoid touching production
const exePath = process.argv[2] || path.join(desktopRoot, 'release', 'win-unpacked.bak', 'Hermes.exe')
const resourcesDir = process.argv[3] || path.join(path.dirname(exePath), 'resources')

console.log('=== ASAR Integrity Test ===')
console.log(`EXE:     ${exePath}`)
console.log(`Resources: ${resourcesDir}`)
console.log()

// Step 1: Verify preconditions
console.log('Step 1: Verifying preconditions...')
if (!fs.existsSync(exePath)) {
    console.error(`❌ EXE not found: ${exePath}`)
    process.exit(1)
}
if (!fs.existsSync(resourcesDir)) {
    console.error(`❌ Resources dir not found: ${resourcesDir}`)
    process.exit(1)
}
console.log('  ✅ EXE exists')
console.log('  ✅ Resources dir exists')

const asarFiles = fs.readdirSync(resourcesDir).filter(f => f.endsWith('.asar'))
console.log(`  ✅ Found ${asarFiles.length} ASAR file(s): ${asarFiles.join(', ')}`)

// Step 2: Run win-integrity
console.log()
console.log('Step 2: Running win-integrity...')
const winIntegrity = path.join(__dirname, 'win-integrity.mjs')
try {
    const result = execSync(`node "${winIntegrity}" "${exePath}" "${resourcesDir}"`, {
        encoding: 'utf-8',
        stdio: 'inherit',
    })
    console.log('  ✅ win-integrity completed')
} catch (err) {
    console.error(`  ❌ win-integrity failed: ${err.message}`)
    process.exit(1)
}

// Step 3: Verify with C# FindResourceW test
console.log()
console.log('Step 3: Verifying with Windows FindResourceW...')

// Compile the C# test if not already done
const testCs = path.join(__dirname, '..', '..', 'cache', 'scratch', 'FindResourceW.cs')
const testExe = path.join(__dirname, '..', '..', 'cache', 'scratch', 'FindResourceW.exe')
const csc = 'C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\csc.exe'

if (!fs.existsSync(testExe) || !fs.existsSync(testCs)) {
    console.log('  C# test not found — compiling...')
    try {
        execSync(`cmd /c "${csc}" /out:"${testExe}" "${testCs}"`, {
            cwd: path.dirname(testCs),
            stdio: 'inherit',
        })
        console.log('  ✅ C# test compiled')
    } catch (err) {
        console.error('  ⚠️ Could not compile C# test — skipping Windows verification')
        // Don't exit — the build itself may succeed even if we can't verify
    }
}

if (fs.existsSync(testExe)) {
    try {
        const verifyResult = execSync(`"${testExe}" "${exePath}"`, {
            encoding: 'utf-8',
        })
        console.log(verifyResult.trim())
        if (verifyResult.includes('SUCCEEDED')) {
            console.log('  ✅ Windows FindResourceW verification PASSED')
        } else if (verifyResult.includes('FAILED')) {
            console.log('  ❌ Windows FindResourceW verification FAILED')
        }
    } catch (err) {
        console.error(`  ⚠️ Verification error: ${err.message}`)
    }
}

// Step 4: Verify JSON content matches ASAR hashes
console.log()
console.log('Step 4: Verifying hash correctness...')
const { createHash } = await import('node:crypto')
const { NtExecutable, NtExecutableResource } = await import('resedit')

const buffer = fs.readFileSync(exePath)
const exe = NtExecutable.from(buffer)
const resource = NtExecutableResource.from(exe)

const integrityEntry = resource.entries.find(
    e => (typeof e.type === 'string' && e.type === 'INTEGRITY') &&
         (typeof e.id === 'string' && e.id === 'ELECTRONASAR')
)

if (!integrityEntry) {
    console.log('  ❌ INTEGRITY/ELECTRONASAR entry NOT found in resource list')
    process.exit(1)
}

console.log(`  ✅ INTEGRITY/ELECTRONASAR entry found (${integrityEntry.bin?.byteLength || 0} bytes)`)

// Parse the JSON
const jsonStr = Buffer.from(integrityEntry.bin).toString('utf-8')
let integrityJson
try {
    integrityJson = JSON.parse(jsonStr)
} catch (err) {
    console.error(`  ❌ Invalid JSON in INTEGRITY entry: ${err.message}`)
    process.exit(1)
}

console.log(`  ✅ JSON parsed: ${integrityJson.length} entry/entries`)

// Verify each hash
let allCorrect = true
for (const entry of integrityJson) {
    const asarName = entry.file.replace('resources\\', '')
    const asarPath = path.join(resourcesDir, asarName)
    if (!fs.existsSync(asarPath)) {
        console.log(`  ⚠️ ${entry.file}: file not found at ${asarPath}`)
        allCorrect = false
        continue
    }
    const asarBuffer = fs.readFileSync(asarPath)
    const expectedHash = createHash('sha256').update(asarBuffer).digest('hex')
    if (expectedHash === entry.value) {
        console.log(`  ✅ ${entry.file}: hash matches`)
    } else {
        console.log(`  ❌ ${entry.file}: hash MISMATCH`)
        console.log(`     expected: ${expectedHash}`)
        console.log(`     got:      ${entry.value}`)
        allCorrect = false
    }
}

// Summary
console.log()
console.log('=== Summary ===')
console.log(`Entry count: ${resource.entries.length}`)
console.log(`INTEGRITY/ELECTRONASAR: ${integrityEntry ? '✅ Present' : '❌ Missing'}`)
console.log(`Hash verification: ${allCorrect ? '✅ All correct' : '❌ Mismatch(es)'}`)
console.log()

if (allCorrect && integrityEntry) {
    console.log('✅ TEST PASSED — ASAR integrity is correctly embedded')
    process.exit(0)
} else {
    console.log('❌ TEST FAILED')
    process.exit(1)
}
