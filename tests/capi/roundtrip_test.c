#include "bale.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#define make_directory(path) _mkdir(path)
#else
#include <sys/stat.h>
#define make_directory(path) mkdir(path, 0755)
#endif

#define CHECK(condition) check((condition), #condition, __LINE__)
#define OK(call) check_status((call), &failure, #call, __LINE__)

enum { big_size = 3 * 1024 * 1024 };

static bale_error failure;

static void put_number(int value) {
    char digits[16];
    size_t count = 0;
    unsigned magnitude = value < 0 ? 0u - (unsigned)value : (unsigned)value;
    do {
        digits[count++] = (char)('0' + magnitude % 10);
        magnitude /= 10;
    } while (magnitude != 0);
    if (value < 0) {
        fputc('-', stderr);
    }
    while (count != 0) {
        fputc(digits[--count], stderr);
    }
}

static void fail_at(int line, const char* first, const char* second) {
    fputs("line ", stderr);
    put_number(line);
    fputs(": ", stderr);
    fputs(first, stderr);
    fputs(second, stderr);
    fputc('\n', stderr);
    exit(1);
}

static void check(bool condition, const char* text, int line) {
    if (!condition) {
        fail_at(line, "check failed: ", text);
    }
}

static void check_status(bale_status status, const bale_error* error, const char* text, int line) {
    if (status != BALE_OK) {
        fputs("line ", stderr);
        put_number(line);
        fputs(": ", stderr);
        fputs(text, stderr);
        fputs(": status ", stderr);
        put_number((int)status);
        fputs(": ", stderr);
        fputs(error->message, stderr);
        fputc('\n', stderr);
        exit(1);
    }
}

static uint8_t* make_noise(size_t size) {
    uint8_t* data = malloc(size);
    uint32_t value = 2463534242U;
    CHECK(data != NULL);
    for (size_t index = 0; index < size; ++index) {
        value ^= value << 13;
        value ^= value >> 17;
        value ^= value << 5;
        data[index] = (uint8_t)value;
    }
    return data;
}

static void write_file(const char* path, const uint8_t* data, size_t size) {
    FILE* file = fopen(path, "wb");
    CHECK(file != NULL);
    CHECK(fwrite(data, 1, size, file) == size);
    CHECK(fclose(file) == 0);
}

static void expect_file(const char* path, const uint8_t* data, size_t size) {
    FILE* file = fopen(path, "rb");
    CHECK(file != NULL);
    uint8_t* found = malloc(size + 1);
    CHECK(found != NULL);
    CHECK(fread(found, 1, size + 1, file) == size);
    CHECK(memcmp(found, data, size) == 0);
    free(found);
    fclose(file);
}

static size_t join_chunk(const bale_chunk* chunk, uint8_t* message, size_t capacity) {
    size_t size = chunk->header.size + chunk->data.size;
    CHECK(size <= capacity);
    for (size_t at = 0; at < chunk->header.size; ++at) {
        message[at] = chunk->header.data[at];
    }
    for (size_t at = 0; at < chunk->data.size; ++at) {
        message[chunk->header.size + at] = chunk->data.data[at];
    }
    return size;
}

static bale_source* scan_tree(void) {
    bale_input input = {"tree", "tree"};
    bale_scan* scan = NULL;
    bale_source* source = NULL;
    bool done = false;

    OK(bale_scan_start(&input, 1, NULL, &scan, &failure));
    CHECK(bale_scan_finish(scan, &source, &failure) == BALE_ERROR_TRUNCATED);
    while (!done) {
        OK(bale_scan_step(scan, &done, &failure));
    }
    bale_scan_progress progress = bale_scan_get_progress(scan);
    CHECK(progress.listed);
    CHECK(progress.total_entries == 4);
    CHECK(progress.bytes == progress.total_bytes);
    OK(bale_scan_finish(scan, &source, &failure));
    bale_scan_destroy(scan);

    CHECK(bale_source_get_totals(source).bytes == big_size + 6);
    CHECK(bale_source_skipped_count(source) == 0);
    return source;
}

static void manifest_listing(void) {
    bale_source* source = scan_tree();
    bale_bytes bytes = bale_source_get_manifest(source);
    bale_manifest* manifest = NULL;
    OK(bale_manifest_open(bytes.data, bytes.size, NULL, &manifest, &failure));
    bale_source_destroy(source);

    CHECK(bale_manifest_get_totals(manifest).bytes == big_size + 6);
    CHECK(bale_manifest_entry_count(manifest) == 4);
    bale_manifest_entry file = bale_manifest_entry_at(manifest, 1);
    CHECK(strcmp(file.entry.path, "tree/big.bin") == 0);
    CHECK(strcmp(file.entry.target, "") == 0);
    CHECK(file.entry.kind == BALE_ENTRY_FILE);
    CHECK(file.entry.has_mtime);
    CHECK(file.size == big_size);
    CHECK(bale_manifest_entry_at(manifest, 2).entry.kind == BALE_ENTRY_DIRECTORY);
    CHECK(bale_manifest_entry_at(manifest, 4).entry.path == NULL);
    bale_manifest_destroy(manifest);
}

static bale_receiver* open_receiver(const bale_source* source) {
    bale_bytes manifest = bale_source_get_manifest(source);
    bale_receiver* receiver = NULL;
    bool done = false;
    OK(bale_receiver_open("state", manifest.data, manifest.size, NULL, &receiver, &failure));
    while (!done) {
        OK(bale_receiver_resume(receiver, &done, &failure));
    }
    return receiver;
}

static size_t send_chunks(bale_source* source, bale_receiver* receiver, size_t limit) {
    static uint8_t message[16 * 1024 * 1024 + 256];
    bale_bytes want;
    const bale_chunk_key* keys = NULL;
    size_t count = 0;

    OK(bale_receiver_want(receiver, &want, &failure));
    OK(bale_source_decode_want(source, want.data, want.size, &keys, &count, &failure));
    for (size_t index = 0; index < count && index < limit; ++index) {
        bale_chunk chunk;
        bale_chunk_outcome outcome = BALE_CHUNK_ALREADY_HELD;
        OK(bale_source_read(source, &keys[index], &chunk, &failure));
        size_t size = join_chunk(&chunk, message, sizeof(message));
        OK(bale_receiver_accept(receiver, message, size, &outcome, &failure));
        CHECK(outcome == BALE_CHUNK_STORED);
    }
    return count;
}

static void manifest_round_trip(const uint8_t* big) {
    bale_source* source = scan_tree();
    bale_receiver* receiver = open_receiver(source);
    CHECK(bale_receiver_commit_start(receiver, "out", NULL, &failure) == BALE_ERROR_TRUNCATED);

    size_t wanted = send_chunks(source, receiver, 1);
    CHECK(wanted > 1);
    bale_receiver_destroy(receiver);

    receiver = open_receiver(source);
    CHECK(bale_receiver_get_progress(receiver).missing_chunks == wanted - 1);
    CHECK(send_chunks(source, receiver, SIZE_MAX) == wanted - 1);

    bool done = false;
    OK(bale_receiver_commit_start(receiver, "out", NULL, &failure));
    while (!done) {
        OK(bale_receiver_commit_step(receiver, &done, &failure));
    }
    CHECK(bale_receiver_get_commit_progress(receiver).bytes == big_size + 6);
    OK(bale_receiver_discard(receiver, &failure));
    bale_receiver_destroy(receiver);
    bale_source_destroy(source);

    expect_file("out/tree/big.bin", big, big_size);
    expect_file("out/tree/sub/hello.txt", (const uint8_t*)"hello\n", 6);
}

static void reuse_previous_copy(void) {
    bale_source* source = scan_tree();
    bale_receiver* receiver = open_receiver(source);
    const char* previous = "out";
    bool done = false;

    OK(bale_receiver_seed_start(receiver, &previous, 1, &failure));
    while (!done) {
        OK(bale_receiver_seed_step(receiver, &done, &failure));
    }
    CHECK(bale_receiver_get_seed_progress(receiver).reused_bytes == big_size + 6);
    CHECK(bale_receiver_get_progress(receiver).missing_chunks == 0);

    bale_pruned_states pruned = {0};
    OK(bale_state_prune("state", 0, &pruned, &failure));
    CHECK(pruned.states == 0);
    bale_receiver_destroy(receiver);
    bale_source_destroy(source);

    bale_state_list* states = NULL;
    OK(bale_state_list_open("state", &states, &failure));
    CHECK(bale_state_list_count(states) == 1);
    CHECK(bale_state_list_at(states, 0).size > big_size);
    bale_state_list_destroy(states);
    OK(bale_state_prune("state", 0, &pruned, &failure));
    CHECK(pruned.states == 1);
}

static void deliver(bale_stream_receiver* receiver, bale_bytes record) {
    OK(bale_stream_receiver_accept(receiver, record.data, record.size, &failure));
}

static void deliver_chunk(bale_stream_receiver* receiver, const bale_stream_chunk* chunk) {
    static uint8_t message[16 * 1024 * 1024 + 256];
    if (chunk->record.size == 0) {
        return;
    }
    deliver(receiver, chunk->record);
    CHECK(bale_stream_receiver_get_progress(receiver).awaiting_chunk);
    size_t size = join_chunk(&chunk->chunk, message, sizeof(message));
    OK(bale_stream_receiver_accept_chunk(receiver, message, size, &failure));
}

static void stream_round_trip(const uint8_t* big) {
    bale_transfer_options options = {0};
    options.codec = BALE_CODEC_LZ4;
    options.chunking = BALE_CHUNKING_CONTENT_DEFINED;
    bale_stream_writer* writer = NULL;
    bale_stream_receiver* receiver = NULL;
    bale_bytes record;
    bale_stream_chunk chunk;

    OK(bale_stream_writer_open(&options, &writer, &failure));
    OK(bale_stream_receiver_open("streamed", NULL, &receiver, &failure));
    OK(bale_stream_writer_start(writer, &record, &failure));
    deliver(receiver, record);

    bale_entry entry = {0};
    entry.path = "big.bin";
    entry.kind = BALE_ENTRY_FILE;
    OK(bale_stream_writer_add(writer, &entry, &record, &failure));
    deliver(receiver, record);

    const uint8_t* data = big;
    size_t size = big_size;
    while (size != 0) {
        OK(bale_stream_writer_write(writer, &data, &size, &chunk, &failure));
        deliver_chunk(receiver, &chunk);
    }
    OK(bale_stream_writer_flush(writer, &chunk, &failure));
    deliver_chunk(receiver, &chunk);
    OK(bale_stream_writer_end_file(writer, &record, &failure));
    deliver(receiver, record);
    OK(bale_stream_writer_finish(writer, &record, &failure));
    deliver(receiver, record);

    bale_stream_progress status = bale_stream_receiver_get_progress(receiver);
    CHECK(status.finished);
    CHECK(status.announced.bytes == big_size);
    CHECK(status.written.extracted == 1);
    bale_stream_writer_destroy(writer);
    bale_stream_receiver_destroy(receiver);
    expect_file("streamed/big.bin", big, big_size);
}

static int count_bytes(void* context, const uint8_t* data, size_t size) {
    (void)data;
    *(uint64_t*)context += size;
    return 0;
}

static int refuse(void* context, const uint8_t* data, size_t size) {
    (void)context;
    (void)data;
    (void)size;
    return 42;
}

static bale_status finish_pack(bale_pack* pack) {
    bool done = false;
    while (!done) {
        bale_status status = bale_pack_step(pack, &done, &failure);
        if (status != BALE_OK) {
            return status;
        }
    }
    return BALE_OK;
}

static int push_upload(void* context, const uint8_t* data, size_t size) {
    return bale_upload_write(context, data, size, NULL) == BALE_OK ? 0 : 1;
}

static void packs(void) {
    bale_input input = {"tree", NULL};
    bale_pack* pack = NULL;

    OK(bale_pack_zip_start(&input, 1, "tree.zip", NULL, &pack, &failure));
    OK(finish_pack(pack));
    CHECK(bale_pack_get_progress(pack).total_files == 2);
    CHECK(bale_pack_get_progress(pack).output_bytes > big_size / 2);
    bale_pack_destroy(pack);
    CHECK(
        bale_pack_zip_start(&input, 1, "tree.zip", NULL, &pack, &failure) ==
        BALE_ERROR_ALREADY_EXISTS
    );

    uint64_t sunk = 0;
    OK(bale_pack_cpio_start(&input, 1, BALE_PACK_GZIP, count_bytes, &sunk, NULL, &pack, &failure));
    OK(finish_pack(pack));
    CHECK(sunk == bale_pack_get_progress(pack).output_bytes);
    bale_pack_destroy(pack);

    OK(bale_pack_cpio_start(&input, 1, BALE_PACK_DVZIP, refuse, NULL, NULL, &pack, &failure));
    CHECK(finish_pack(pack) == BALE_ERROR_ABORTED);
    CHECK(failure.status == BALE_ERROR_ABORTED);
    CHECK(failure.system_code == 42);
    bale_pack_destroy(pack);
}

static void rejections(void) {
    bale_input missing = {"does-not-exist", "x"};
    bale_scan* scan = NULL;
    bale_receiver* receiver = NULL;
    const uint8_t garbage[4] = {1, 2, 3, 4};
    bool done = false;

    CHECK(bale_abi_version() == BALE_ABI_VERSION);
    OK(bale_scan_start(&missing, 1, NULL, &scan, &failure));
    CHECK(bale_scan_step(scan, &done, &failure) == BALE_ERROR_IO);
    CHECK(failure.system_code != 0);
    CHECK(failure.message != NULL);
    bale_scan_destroy(scan);
    scan = NULL;
    CHECK(bale_scan_step(NULL, &done, NULL) == BALE_ERROR_INVALID_ARGUMENT);

    bale_status status =
        bale_receiver_open("state", garbage, sizeof(garbage), NULL, &receiver, &failure);
    CHECK(status != BALE_OK);
    CHECK(receiver == NULL);

    bale_input tree = {"tree", "tree"};
    bale_transfer_options tight = {0};
    tight.limits.max_total_bytes = 16;
    OK(bale_scan_start(&tree, 1, &tight, &scan, &failure));
    CHECK(bale_scan_step(scan, &done, &failure) == BALE_ERROR_LIMIT_EXCEEDED);
    bale_scan_destroy(scan);
    scan = NULL;
    tight.chunking = 99;
    CHECK(bale_scan_start(&tree, 1, &tight, &scan, &failure) == BALE_ERROR_UNSUPPORTED);
    tight.chunking = BALE_CHUNKING_FIXED;
    tight.codec = 99;
    CHECK(bale_scan_start(&tree, 1, &tight, &scan, &failure) != BALE_OK);

    bale_scan_destroy(NULL);
    bale_source_destroy(NULL);
    bale_receiver_destroy(NULL);
    bale_stream_writer_destroy(NULL);
    bale_stream_receiver_destroy(NULL);
    bale_pack_destroy(NULL);
}

static void peer_receives(const uint8_t* big) {
    bale_zip* zip = NULL;
    bool done = false;
    OK(bale_zip_open("tree.zip", NULL, &zip, &failure));
    CHECK(bale_zip_get_totals(zip).files == 2);
    CHECK(bale_zip_get_totals(zip).bytes == big_size + 6);
    CHECK(bale_zip_extract_step(zip, &done, &failure) == BALE_ERROR_INVALID_ARGUMENT);
    OK(bale_zip_extract_start(zip, "unzipped", NULL, &failure));
    while (!done) {
        OK(bale_zip_extract_step(zip, &done, &failure));
    }
    CHECK(bale_zip_get_progress(zip).bytes == big_size + 6);
    bale_zip_destroy(zip);
    expect_file("unzipped/big.bin", big, big_size);

    bale_upload* upload = NULL;
    bale_pack* pack = NULL;
    bale_input input = {"tree", "tree"};
    OK(bale_upload_open("uploaded", NULL, &upload, &failure));
    OK(
        bale_pack_cpio_start(&input, 1, BALE_PACK_DVZIP, push_upload, upload, NULL, &pack, &failure)
    );
    OK(finish_pack(pack));
    OK(bale_upload_finish(upload, &failure));
    bale_pack_destroy(pack);
    bale_upload_destroy(upload);
    expect_file("uploaded/tree/big.bin", big, big_size);

    bale_destination* destination = NULL;
    bale_entry entry = {0};
    entry.kind = BALE_ENTRY_FILE;
    OK(bale_destination_open("single", NULL, &destination, &failure));
    entry.path = "../escape";
    CHECK(bale_destination_begin(destination, &entry, &failure) == BALE_ERROR_UNSAFE_PATH);
    entry.path = "dir/kept";
    CHECK(bale_destination_write(destination, big, 1, &failure) == BALE_ERROR_INVALID_ARGUMENT);
    OK(bale_destination_begin(destination, &entry, &failure));
    OK(bale_destination_write(destination, big, 100, &failure));
    OK(bale_destination_commit(destination, &failure));
    OK(bale_destination_begin(destination, &entry, &failure));
    OK(bale_destination_write(destination, big, 100, &failure));
    OK(bale_destination_commit(destination, &failure));
    CHECK(bale_destination_get_progress(destination).unchanged == 1);
    OK(bale_destination_begin(destination, &entry, &failure));
    OK(bale_destination_write(destination, big, 99, &failure));
    CHECK(bale_destination_commit(destination, &failure) == BALE_ERROR_ALREADY_EXISTS);
    OK(bale_destination_abort(destination, &failure));
    entry.path = "dir/dropped";
    OK(bale_destination_begin(destination, &entry, &failure));
    OK(bale_destination_write(destination, big, 100, &failure));
    OK(bale_destination_abort(destination, &failure));
    OK(bale_destination_finish(destination, &failure));
    CHECK(bale_destination_get_progress(destination).extracted == 1);
    bale_destination_destroy(destination);
    expect_file("single/dir/kept", big, 100);
    CHECK(fopen("single/dir/dropped", "rb") == NULL);

    bale_zip_destroy(NULL);
    bale_upload_destroy(NULL);
    bale_destination_destroy(NULL);
}

int main(void) {
    uint8_t* big = make_noise(big_size);
    CHECK(make_directory("tree") == 0);
    CHECK(make_directory("tree/sub") == 0);
    write_file("tree/big.bin", big, big_size);
    write_file("tree/sub/hello.txt", (const uint8_t*)"hello\n", 6);

    rejections();
    manifest_listing();
    manifest_round_trip(big);
    reuse_previous_copy();
    stream_round_trip(big);
    packs();
    peer_receives(big);

    free(big);
    return 0;
}
