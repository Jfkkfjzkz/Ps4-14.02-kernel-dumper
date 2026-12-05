/**
 * kernel_dump.js — kernel .text dumper for PS4
 *
 * called from afterglow-g.js after openRing0() succeeds.
 * uses k.read() to pull kernel .text in chunks, POSTs to server.
 * writes dump_log.txt server-side on completion.
 *
 * usage in afterglow-g.js attempt():
 *   import { kernelDump } from './kernel_dump.js';
 *   // after openRing0 and k.base() succeed:
 *   if (ctx.params.get("mode") === "dump") {
 *       await kernelDump(k, kbase, say);
 *       return;
 *   }
 */

// kernel .text size — 14.02 dump is 28,468,720 bytes (0x1B26AF0)
// round up to 0x1B30000 (28,573,696) for safety margin
const KERNEL_TEXT_SIZE = 0x1B30000;
const CHUNK_SIZE       = 0x10000;   // 64KB per read — safe for k.read()
const FIRMWARE         = "1404";

export async function kernelDump(k, kbase, say) {
    const startTime = performance.now();
    say("[dump] kernel dump mode — firmware " + FIRMWARE);
    say("[dump] kbase = 0x" + kbase.toString(16));
    say("[dump] target size: " + KERNEL_TEXT_SIZE + " bytes (" + (KERNEL_TEXT_SIZE / 1024 / 1024).toFixed(1) + " MB)");
    say("[dump] chunk size: " + CHUNK_SIZE + " bytes");

    const host = location.origin;

    // signal dump start
    try {
        const startResp = await fetch(host + "/dump_start", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                firmware: FIRMWARE,
                kbase: "0x" + kbase.toString(16),
                size: KERNEL_TEXT_SIZE
            })
        });
        const startJson = await startResp.json();
        say("[dump] server ready -> " + startJson.file);
    } catch (e) {
        say("[dump] ERROR: server not responding — " + e.message);
        return false;
    }

    // read and send chunks
    const totalChunks = Math.ceil(KERNEL_TEXT_SIZE / CHUNK_SIZE);
    let sent = 0;
    let errors = 0;

    for (let i = 0; i < totalChunks; i++) {
        const offset = i * CHUNK_SIZE;
        const remaining = KERNEL_TEXT_SIZE - offset;
        const readSize = Math.min(CHUNK_SIZE, remaining);
        const addr = kbase + offset;

        let buf;
        try {
            buf = k.read(addr, readSize);
        } catch (e) {
            say("[dump] read error at offset 0x" + offset.toString(16) + ": " + e.message);
            errors++;
            if (errors > 5) {
                say("[dump] too many read errors, aborting");
                await reportError(host, "too many read errors at offset 0x" + offset.toString(16));
                return false;
            }
            // zero-fill failed chunk
            buf = new Uint8Array(readSize);
        }

        // POST chunk as raw bytes
        try {
            await fetch(host + "/dump_chunk", {
                method: "POST",
                headers: { "Content-Type": "application/octet-stream" },
                body: buf
            });
        } catch (e) {
            say("[dump] upload error at chunk " + i + ": " + e.message);
            await reportError(host, "upload failed at chunk " + i + ": " + e.message);
            return false;
        }

        sent += readSize;

        // progress every 50 chunks (~3.2MB)
        if (i % 50 === 0 || i === totalChunks - 1) {
            const pct = ((sent / KERNEL_TEXT_SIZE) * 100).toFixed(1);
            say("[dump] " + pct + "% — " + sent + " / " + KERNEL_TEXT_SIZE + " bytes");
        }
    }

    const elapsed = Math.round(performance.now() - startTime);
    say("[dump] all chunks sent — " + sent + " bytes in " + elapsed + "ms");

    // signal completion — server writes dump_log.txt
    try {
        const finResp = await fetch(host + "/dump_finish", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ elapsed_ms: elapsed, total: sent, errors: errors })
        });
        const finJson = await finResp.json();
        say("[dump] DONE — server confirmed " + finJson.total + " bytes, " + finJson.chunks + " chunks");
        say("[dump] dump_log.txt saved on server");
    } catch (e) {
        say("[dump] warning: completion signal failed — " + e.message);
    }

    return true;
}

async function reportError(host, msg) {
    try {
        await fetch(host + "/dump_error", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ error: msg })
        });
    } catch (_) {}
}
