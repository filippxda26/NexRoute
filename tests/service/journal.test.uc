let t = require("t");
let stub = require("stub");
let fs = require("fs");
let journal = require("service.journal");

t.test("clearing the private file never restores the same syslog history", () => {
    journal.paths.file = stub.tmpdir() + "/nexroute.log";
    t.eq(journal.sync([ "old", "last" ]), { success: true, lines: [ "old", "last" ] });
    t.eq(journal.read(), "old\nlast\n");
    t.eq(journal.clear([ "old", "last" ]), true);
    t.eq(fs.readfile(journal.paths.file), "");
    t.eq(journal.sync([ "old", "last" ]), { success: true, lines: [] });
    t.eq(journal.read(), "");
    t.eq(journal.sync([ "last", "new" ]), { success: true, lines: [ "new" ] });
    t.eq(journal.read(), "new\n");
    t.eq(fs.stat(journal.paths.file).mode & 0777, 0600);
});

t.test("the journal serves a complete snapshot below the retention limit in pages", () => {
    journal.paths.file = stub.tmpdir() + "/nexroute.log";
    let line = "0123456789\n";
    let text = "";
    for (let i = 0; i < 15000; i++)
        text += line;
    fs.writefile(journal.paths.file, text);
    t.eq(journal.sync([ "new" ]).success, true);
    t.eq(journal.read(), text + "new\n");
    let size = journal.size();
    let offset = 0;
    let result = "";
    while (offset < size) {
        let page = journal.page(offset, size);
        t.ok(page != null);
        if (page == null)
            break;
        result += b64dec(page.chunk);
        offset = page.next;
    }
    t.eq(result, text + "new\n");
});

t.test("oversized legacy journals are compacted even without new lines", () => {
    journal.paths.file = stub.tmpdir() + "/nexroute.log";
    journal.limits.max_bytes = 24;
    journal.limits.retain_bytes = 18;
    fs.writefile(journal.paths.file, "0000000000\n1111111111\n2222222222\n3333333333\n");
    t.eq(journal.sync([]), { success: true, lines: [], rotated: true });
    t.eq(journal.read(), "3333333333\n");
    t.ok(journal.size() <= 24);
    t.eq(fs.stat(journal.paths.file).mode & 0777, 0600);
    journal.limits.max_bytes = journal.MAX_BYTES;
    journal.limits.retain_bytes = 8 * 1024 * 1024;
});

t.test("rotation makes room before append and keeps the newest complete lines", () => {
    journal.paths.file = stub.tmpdir() + "/nexroute.log";
    journal.limits.max_bytes = 24;
    journal.limits.retain_bytes = 18;
    t.eq(journal.sync([ "aaaaa", "bbbbb", "ccccc", "ddddd" ]).success, true);
    let result = journal.sync([ "ddddd", "eeeee" ]);
    t.eq(result, { success: true, lines: [ "eeeee" ], rotated: true });
    t.eq(journal.read(), "bbbbb\nccccc\nddddd\neeeee\n");
    t.eq(journal.sync([ "ddddd", "eeeee" ]), { success: true, lines: [] });
    t.ok(journal.size() <= 24);
    journal.limits.max_bytes = journal.MAX_BYTES;
    journal.limits.retain_bytes = 8 * 1024 * 1024;
});

t.test("repeated busy polls keep the journal below its byte limit", () => {
    journal.paths.file = stub.tmpdir() + "/nexroute.log";
    journal.limits.max_bytes = 64;
    journal.limits.retain_bytes = 40;
    for (let i = 0; i < 200; i++) {
        let line = sprintf("debug line %04d", i);
        t.eq(journal.sync([ line ]).success, true);
        t.ok(journal.size() <= 64);
        t.ok(index(journal.read(), line + "\n") >= 0);
    }
    journal.limits.max_bytes = journal.MAX_BYTES;
    journal.limits.retain_bytes = 8 * 1024 * 1024;
});

t.test("reverse pages start at line boundaries and reconstruct UTF-8 history", () => {
    journal.paths.file = stub.tmpdir() + "/nexroute.log";
    let line = "строка журнала 0123456789\n";
    let text = "";
    for (let i = 0; i < 2000; i++)
        text += line;
    fs.writefile(journal.paths.file, text);
    let before = journal.size();
    let rebuilt = "";
    let pages = 0;
    while (before > 0) {
        let page = journal.page_before(before);
        t.ok(page != null && page.start < before);
        if (page == null || page.start >= before)
            break;
        t.eq(page.end, before);
        t.ok(page.end - page.start <= journal.CHUNK_BYTES);
        rebuilt = b64dec(page.chunk) + rebuilt;
        before = page.start;
        pages++;
    }
    t.ok(pages > 1);
    t.eq(rebuilt, text);
    t.eq(journal.page_before(0).chunk, "");
    t.eq(journal.page_before(journal.size() + 1), null);
});

t.done();
