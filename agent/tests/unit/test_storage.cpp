#include <gtest/gtest.h>
#include <unistd.h>

#include <regex>

#include "sshmon/event.hpp"
#include "sshmon/storage.hpp"

using namespace sshmon;

namespace {
std::string tempDb() {
    char tmpl[] = "/tmp/sshmon-test-XXXXXX";
    std::string dir = ::mkdtemp(tmpl);
    return dir + "/events.db";
}
}  // namespace

TEST(Storage, PersistFetchRemoveAndCheckpoint) {
    auto path = tempDb();
    {
        Storage db(path);
        EXPECT_FALSE(db.checkpoint("journal"));
        db.persist({{"a", "{\"n\":1}"}, {"b", "{\"n\":2}"}}, "journal", "cursor-1");
        EXPECT_EQ(db.checkpoint("journal"), "cursor-1");
        auto batch = db.fetchBatch(10);
        ASSERT_EQ(batch.size(), 2u);
        EXPECT_EQ(batch[0].id, "a");
        db.remove({"a"});
        EXPECT_EQ(db.stats().pending, 1);
    }
    // Survives reopening (restart) and migrations are idempotent.
    Storage db(path);
    EXPECT_EQ(db.checkpoint("journal"), "cursor-1");
    EXPECT_EQ(db.fetchBatch(10).at(0).id, "b");
}

TEST(Storage, DuplicateIdIsIgnoredAndCheckpointStillAdvances) {
    Storage db(tempDb());
    db.persist({{"a", "1"}}, "s", "p1");
    db.persist({{"a", "2"}}, "s", "p2");
    EXPECT_EQ(db.stats().pending, 1);
    EXPECT_EQ(db.checkpoint("s"), "p2");
    db.persist({}, "s", "p3");  // only noise lines read: checkpoint must move anyway
    EXPECT_EQ(db.checkpoint("s"), "p3");
}

TEST(Storage, IsolateMovesToRejected) {
    Storage db(tempDb());
    db.persist({{"a", "1"}, {"b", "2"}}, "s", "p");
    db.isolate("a", "schema");
    auto st = db.stats();
    EXPECT_EQ(st.pending, 1);
    EXPECT_EQ(st.rejected, 1);
    EXPECT_EQ(st.bytes, 1);
}

TEST(Storage, TwoConnectionsConcurrently) {
    auto path = tempDb();
    Storage writer(path), reader(path);
    writer.persist({{"a", "1"}}, "s", "p");
    EXPECT_EQ(reader.fetchBatch(5).size(), 1u);
}

TEST(Event, UuidAndPayload) {
    auto id = newUuidV4();
    EXPECT_TRUE(std::regex_match(id, std::regex("[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")));
    EXPECT_NE(id, newUuidV4());
    SshEvent ev;
    ev.eventType = "invalid_user";
    ev.timestampUs = int64_t(1795921823) * 1000000 + 776555;
    ev.username = std::string("bad\xff");
    ev.sourceIp = "203.0.113.42";
    auto p = toPayload(ev, "id-1");
    EXPECT_NE(p.find("\"timestamp\":\"2026-11-29T03:10:23.776Z\""), std::string::npos) << p;
    EXPECT_NE(p.find("\"schemaVersion\":1"), std::string::npos);
    EXPECT_EQ(p.find("sourcePort"), std::string::npos);  // missing fields are omitted
}
