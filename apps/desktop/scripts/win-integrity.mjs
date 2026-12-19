/**
 * win-integrity.mjs — Embed ASAR integrity JSON into the Windows PE resource section.
 *
 * After electron-builder packs the app, it injects an ELECTRONASAR resource with
 * ASAR integrity hashes. In some builds this injection is silently dropped or
 * contains empty data. This hook recomputes the hashes and writes a correct
 * INTEGRITY/ELECTRONASAR resource into the product exe using resedit.
 *
 * Called from after-pack.mjs on Windows only. Does NOT run on macOS/Linux.
 *
 * Best-effort: a failure here must never block the build. We log and resolve.
 */

import { createHash } from 'node:crypto'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import fs from 'node:fs'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const reseditPath = path.join(__dirname, '..', '..', '..', 'node_modules', '.pnpm', 'resedit@1.7.2', 'node_modules', 'resedit', 'dist', 'index.js')

/** @type {{ NtExecutable: any, NtExecutableResource: any }} */
let resedit
try {
    resedit = await import(pathToFileURL(reseditPath).href)
} catch (err) {
    console.error(`[win-integrity] resedit load failed: ${err.message}`)
    process.exit(1)
}
const { NtExecutable, NtExecutableResource } = resedit

/**
 * Compute the ASAR integrity JSON for every .asar file under the resources directory.
 *
 * Electron expects the format:
 * [{ "file": "resources\\app.asar", "alg": "sha256", "value": "<64-hex>" }]
 *
 * The hash is the SHA256 of the entire ASAR file (the file attribute uses
 * backslashes because Electron's platformPackager normalises them).
 */
export function computeAsarIntegrity(resourcesDir) {
    const entries = []

    // Find all .asar files under the resources directory
    const asarFiles = []
    for (const name of fs.readdirSync(resourcesDir)) {
        if (name.endsWith('.asar')) {
            asarFiles.push(name)
        }
    }
    asarFiles.sort()

    for (const asarFile of asarFiles) {
        const asarPath = path.join(resourcesDir, asarFile)
        const buffer = fs.readFileSync(asarPath)
        const hash = createHash('sha256').update(buffer).digest('hex')
        entries.push({
            file: `resources\\${asarFile}`,
            alg: 'sha256',
            value: hash,
        })
    }

    return JSON.stringify(entries)
}

/**
 * Embed the ASAR integrity JSON into the product exe as an INTEGRITY/ELECTRONASAR
 * resource entry. The original RT_RCDATA ID=1 entry is preserved.
 *
 * @param {string} exePath - Full path to the product exe file
 * @param {string} resourcesDir - Full path to the unpacked app's resources directory
 * @returns {{ success: boolean; message: string; entryCountBefore: number; entryCountAfter: number }}
 */
export function embedAsarIntegrity(exePath, resourcesDir) {
    if (!fs.existsSync(exePath)) {
        return { success: false, message: `EXE not found: ${exePath}` }
    }

    // Compute integrity JSON
    let integrityJson
    try {
        integrityJson = computeAsarIntegrity(resourcesDir)
    } catch (err) {
        return { success: false, message: `Failed to compute ASAR integrity: ${err.message}` }
    }

    // Read the EXE
    let buffer
    try {
        buffer = fs.readFileSync(exePath)
    } catch (err) {
        return { success: false, message: `Failed to read EXE: ${err.message}` }
    }

    // Parse the PE
    let exe
    try {
        exe = NtExecutable.from(buffer)
    } catch (err) {
        return { success: false, message: `Failed to parse PE: ${err.message}` }
    }

    // Parse existing resources
    let resource
    try {
        resource = NtExecutableResource.from(exe)
    } catch (err) {
        return { success: false, message: `Failed to parse resources: ${err.message}` }
    }

    const entryCountBefore = resource.entries.length

    // Check if INTEGRITY/ELECTRONASAR already exists — if so, skip
    const existing = resource.entries.find(
        e => (typeof e.type === 'string' && e.type === 'INTEGRITY') &&
             (typeof e.id === 'string' && e.id === 'ELECTRONASAR')
    )
    if (existing) {
        return {
            success: true,
            message: 'INTEGRITY/ELECTRONASAR resource already present — skipped',
            entryCountBefore,
            entryCountAfter: entryCountBefore,
        }
    }

    // Add the new INTEGRITY resource
    const integrityBuffer = Buffer.from(integrityJson, 'utf-8')

    resource.entries.push({
        type: 'INTEGRITY',
        id: 'ELECTRONASAR',
        bin: integrityBuffer.buffer.slice(
            integrityBuffer.byteOffset,
            integrityBuffer.byteOffset + integrityBuffer.length
        ),
        lang: 0x0409, // US English
        codepage: 1200, // UTF-16
    })

    // Regenerate the resource directory
    try {
        resource.outputResource(exe)
    } catch (err) {
        return { success: false, message: `Failed to output resource: ${err.message}` }
    }

    // Generate the full PE
    let newBuffer
    try {
        newBuffer = Buffer.from(exe.generate())
    } catch (err) {
        return { success: false, message: `Failed to generate PE: ${err.message}` }
    }

    // Write back
    try {
        fs.writeFileSync(exePath, newBuffer)
    } catch (err) {
        return { success: false, message: `Failed to write EXE: ${err.message}` }
    }

    const entryCountAfter = resource.entries.length

    return {
        success: true,
        message: `Embedding succeeded. ${entryCountAfter - entryCountBefore} entry added (${entryCountBefore} → ${entryCountAfter} entries). Integrity JSON: ${integrityJson.length} bytes.`,
        entryCountBefore,
        entryCountAfter,
    }
}

/**
 * CLI entry point: `node win-integrity.mjs <exe-path> <resources-dir>`
 *
 * Guard: only run CLI logic when this file is the main entry point
 * with exactly 2 positional arguments (exe-path and resources-dir).
 * Both must look like file paths (not flags like --x64, --compute-only).
 * When imported (e.g. by after-pack.mjs), process.argv[1] is the
 * electron-builder executable, not this file.
 */
function isCLI() {
    const mainArg = process.argv[1]
    if (!mainArg) return false
    if (!mainArg.endsWith('win-integrity.mjs')) return false
    // Must have exactly 2 positional path arguments (argv[2] + argv[3])
    const exePath = process.argv[2]
    const resourcesDir = process.argv[3]
    if (!exePath || !resourcesDir) return false
    // Both must look like file paths (not flags)
    if (exePath.startsWith('-') || resourcesDir.startsWith('-')) return false
    return true
}

if (isCLI()) {
    const [exePath, resourcesDir] = process.argv.slice(2)
    if (!exePath || !resourcesDir) {
        console.error('Usage: win-integrity.mjs <exe-path> <resources-dir>')
        process.exit(1)
    }

    const result = embedAsarIntegrity(exePath, resourcesDir)
    console.log(JSON.stringify(result))

    if (!result.success) {
        console.error(`FAILED: ${result.message}`)
        process.exit(1)
    } else {
        console.log(`OK: ${result.message}`)
        process.exit(0)
    }
}
