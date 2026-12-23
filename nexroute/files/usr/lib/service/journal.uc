// Private copy of NexRoute's syslog messages. The state service is
// its sole writer; the CLI and diagnostic report only read it.
let fs = require("fs");
let common = require("core.common");

let paths = { file: "/var/log/nexroute.log" };
// Bound both the private tmpfs journal and the memory needed to move it.
const CHUNK_BYTES = 32 * 1024;
const MAX_BYTES = 10 * 1024 * 1024;
const RETAIN_BYTES = 8 * 1024 * 1024;
// Kept in one object so retention can be exercised with small files in tests.
let limits = { max_bytes: MAX_BYTES, retain_bytes: RETAIN_BYTES };

function read() {
    // The CLI's explicit full export is bounded too, including a legacy oversized file.
    let total = size();
    if (total == 0)
        return "";
    let file = fs.open(paths.file, "r");
    if (file == null)
        return "";
    let start = line_start(file, max(0, total - limits.max_bytes), total);
    let value = start == null || start == total || !file.seek(start, 0)
        ? "" : (file.read(total - start) ?? "");
    file.close();
    return value;
}

// Atomic replacement also ensures readers never see a partial log.
function write_private(path, value) {
    if (!common.ensure_dir(common.parent_dir(path)))
        return false;
    let now = clock();
    let temp = sprintf("%s.%d.%d.tmp", path, now[0], now[1]);
    let file = fs.open(temp, "wx", 0600);
    if (file == null)
        return false;
    let written = file.write(value);
    let closed = file.close();
    if (written != length(value) || !closed || !fs.rename(temp, path)) {
        fs.unlink(temp);
        return false;
    }
    return true;
}

function append(value) {
    if (!common.ensure_dir(common.parent_dir(paths.file)))
        return false;
    let file = fs.open(paths.file, "a", 0600);
    if (file == null)
        return false;
    let written = file.write(value);
    let closed = file.close();
    return written == length(value) && !!closed;
}

// Read a fixed snapshot in transport-sized pieces, preserving bytes across
// UTF-8 boundaries. The state service invalidates snapshots on compaction.
function size() {
    return fs.stat(paths.file)?.size ?? 0;
}

function page(offset, end) {
    if (offset < 0 || end < offset || end > size())
        return null;
    if (offset == end)
        return { chunk: "", next: end, size: end };
    let file = fs.open(paths.file, "r");
    if (file == null)
        return null;
    let value = file.seek(offset, 0) ? file.read(min(CHUNK_BYTES, end - offset)) : null;
    file.close();
    if (value == null || length(value) == 0)
        return null;
    return { chunk: b64enc(value), next: offset + length(value), size: end };
}

// Find the first complete line at or after a byte offset, without reading the
// skipped history into memory. A single oversized line can be discarded.
function line_start(file, offset, total) {
    if (offset <= 0 || offset >= total)
        return min(max(0, offset), total);
    if (!file.seek(offset - 1, 0))
        return null;
    if (file.read(1) == "\n")
        return offset;
    while (offset < total) {
        let data = file.read(min(CHUNK_BYTES, total - offset));
        if (data == null || length(data) == 0)
            return null;
        let newline = index(data, "\n");
        if (newline >= 0)
            return offset + newline + 1;
        offset += length(data);
    }
    return total;
}

// A reverse page is normally line-aligned. For an unusually long record,
// fall back to a bounded byte slice so every request still makes progress.
function page_before(before) {
    let total = size();
    let end = before == null ? total : before;
    if (end < 0 || end > total)
        return null;
    if (end == 0)
        return { chunk: "", start: 0, end: 0, size: total };
    let start = max(0, end - CHUNK_BYTES);
    let file = fs.open(paths.file, "r");
    if (file == null)
        return null;
    let aligned = line_start(file, start, end);
    if (aligned != null && aligned < end)
        start = aligned;
    let data = file.seek(start, 0) ? file.read(end - start) : null;
    file.close();
    if (data == null || length(data) != end - start)
        return null;
    return { chunk: b64enc(data), start, end, size: total };
}

// Keep the last complete records in a bounded temporary file. Only the state
// service writes the journal, so a fixed staging name is safe and recoverable
// after an interrupted rotation. Readers see either the old or the new file.
function copy_tail(total, keep) {
    let input = fs.open(paths.file, "r");
    if (input == null)
        return false;
    let start = line_start(input, max(0, total - keep), total);
    if (start == null || (start < total && !input.seek(start, 0))) {
        input.close();
        return false;
    }
    let temp = paths.file + ".rotate";
    fs.unlink(temp);
    let output = fs.open(temp, "wx", 0600);
    if (output == null) {
        input.close();
        return false;
    }
    let ok = true;
    while (start < total) {
        let chunk = input.read(min(CHUNK_BYTES, total - start));
        if (chunk == null || length(chunk) == 0 || output.write(chunk) != length(chunk)) {
            ok = false;
            break;
        }
        start += length(chunk);
    }
    input.close();
    let closed = output.close();
    if (!ok || !closed || !fs.rename(temp, paths.file)) {
        fs.unlink(temp);
        return false;
    }
    return true;
}

function compact(keep) {
    let total = size();
    if (total <= keep)
        return { success: true };
    if (copy_tail(total, keep))
        return { success: true, rotated: true };

    // If tmpfs cannot accommodate the staging file (e.g. on upgrade from a
    // huge legacy journal), salvage at most one page and truncate in place.
    // Do not append anything if even this bounded recovery fails.
    let input = fs.open(paths.file, "r");
    if (input == null)
        return { success: false };
    let start = line_start(input, max(0, total - min(keep, CHUNK_BYTES)), total);
    let data = start == null ? null : start == total ? "" :
        (input.seek(start, 0) ? input.read(total - start) : null);
    input.close();
    if (data == null)
        return { success: false };
    let output = fs.open(paths.file, "w", 0600);
    if (output == null)
        return { success: false };
    let written = output.write(data);
    let closed = output.close();
    return { success: written == length(data) && !!closed, rotated: true };
}

function bounded_batch(value) {
    if (length(value) <= limits.max_bytes)
        return value;
    let start = length(value) - limits.max_bytes;
    if (substr(value, start - 1, 1) != "\n") {
        let newline = index(substr(value, start), "\n");
        if (newline < 0)
            return "";
        start += newline + 1;
    }
    return substr(value, start);
}

// Keep the last seen syslog line separately, including when the visible file
// is empty. Restarting the state service must not restore cleared history.
function pending(tail, anchor) {
    if (anchor != null && anchor != "")
        for (let i = length(tail) - 1; i >= 0; i--)
            if (tail[i] == anchor)
                return slice(tail, i + 1);
    return tail;
}

function sync(tail) {
    // Remove a staging file left by a killed state service, even on an idle poll.
    fs.unlink(paths.file + ".rotate");
    let anchor = fs.readfile(paths.file + ".cursor");
    let lines = tail == null ? [] : pending(tail, anchor);
    let value = length(lines) ? bounded_batch(join("\n", lines) + "\n") : "";
    let result = { success: true, lines: [] };
    if (size() > limits.max_bytes - length(value)) {
        let rotation = compact(min(limits.retain_bytes, limits.max_bytes - length(value)));
        if (rotation.rotated)
            result.rotated = true;
        if (!rotation.success) {
            result.success = false;
            return result;
        }
    }
    if (tail == null) {
        result.success = false;
        return result;
    }
    if (length(lines) == 0)
        return result;
    if ((length(value) && !append(value)) ||
        !write_private(paths.file + ".cursor", tail[length(tail) - 1])) {
        result.success = false;
        return result;
    }
    result.lines = lines;
    return result;
}

function clear(tail) {
    // Record the current syslog boundary before truncating the journal.
    if (!write_private(paths.file + ".cursor", length(tail) ? tail[length(tail) - 1] : ""))
        return false;
    return write_private(paths.file, "");
}

return { paths, limits, read, sync, clear, pending, size, page, page_before, CHUNK_BYTES, MAX_BYTES };
