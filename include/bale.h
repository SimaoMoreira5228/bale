#ifndef BALE_H
#define BALE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BALE_ABI_VERSION 1

/*
 * A handle is used by one thread at a time; distinct handles are independent. Every handle is
 * released with its destroy function, which accepts NULL. Pointers returned through a handle are
 * borrowed from it and stay valid until the next call that takes the same handle without const, or
 * until it is destroyed, unless noted otherwise. Strings are UTF-8 and NUL terminated.
 */

typedef enum bale_status {
    BALE_OK = 0,
    BALE_ERROR_TRUNCATED = 1,
    BALE_ERROR_MALFORMED = 2,
    BALE_ERROR_UNSUPPORTED = 3,
    BALE_ERROR_INTEGRITY = 4,
    BALE_ERROR_LIMIT_EXCEEDED = 5,
    BALE_ERROR_UNSAFE_PATH = 6,
    BALE_ERROR_ALREADY_EXISTS = 7,
    BALE_ERROR_PASSWORD_REQUIRED = 8,
    BALE_ERROR_IO = 9,
    BALE_ERROR_INVALID_ARGUMENT = 10,
    BALE_ERROR_OUT_OF_MEMORY = 11,
    BALE_ERROR_ABORTED = 12,
    BALE_ERROR_INTERNAL = 13
} bale_status;

#define BALE_NO_OFFSET UINT64_MAX

/* Optional out-parameter of every fallible call, written only on failure. message is static. */
typedef struct bale_error {
    bale_status status;
    int32_t system_code;
    uint64_t offset;
    const char* message;
} bale_error;

typedef struct bale_bytes {
    const uint8_t* data;
    size_t size;
} bale_bytes;

/* Zero selects the default of each field; a NULL pointer selects every default. */
typedef struct bale_limits {
    uint64_t max_entries;
    uint64_t max_total_bytes;
    uint64_t max_entry_bytes;
    uint32_t max_path_bytes;
    uint32_t max_depth;
} bale_limits;

typedef enum bale_codec { BALE_CODEC_ZSTD = 0, BALE_CODEC_LZ4 = 1, BALE_CODEC_NONE = 2 } bale_codec;

/*
 * Fixed chunks are 1 MiB. Content-defined chunks are 256 KiB to 4 MiB, 1 MiB on average, and keep
 * matching after bytes are inserted or removed, so a repeat send of edited files reuses more of
 * what the receiver holds.
 */
typedef enum bale_chunking {
    BALE_CHUNKING_FIXED = 0,
    BALE_CHUNKING_CONTENT_DEFINED = 1
} bale_chunking;

/* Zero selects the default of each field. */
typedef struct bale_transfer_options {
    bale_limits limits;
    uint32_t codec;
    int32_t level;
    uint32_t workers;
    uint32_t chunking;
} bale_transfer_options;

/* Under NEVER, an existing identical file or link is left as it is and counted as unchanged. */
typedef enum bale_overwrite {
    BALE_OVERWRITE_NEVER = 0,
    BALE_OVERWRITE_REPLACE = 1,
    BALE_OVERWRITE_SKIP = 2
} bale_overwrite;

typedef enum bale_symlinks {
    BALE_SYMLINKS_REFUSE = 0,
    BALE_SYMLINKS_SKIP = 1,
    BALE_SYMLINKS_ALLOW_CONTAINED = 2
} bale_symlinks;

/*
 * New files and directories follow the process umask.
 * Directories that already exist are never modified. Names Windows cannot hold are refused on
 * Windows, and elsewhere only with portable_names.
 */
typedef struct bale_extract_policy {
    bale_limits limits;
    uint32_t overwrite;
    uint32_t symlinks;
    bool portable_names;
} bale_extract_policy;

/* An empty or NULL name is allowed for a directory and places its contents at the root. */
typedef struct bale_input {
    const char* path;
    const char* name;
} bale_input;

typedef struct bale_totals {
    uint64_t entries;
    uint64_t bytes;
} bale_totals;

typedef struct bale_skipped {
    const char* path;
    const char* reason;
} bale_skipped;

typedef struct bale_chunk_key {
    uint8_t digest[32];
    uint64_t length;
} bale_chunk_key;

/* The chunk message on the wire is header immediately followed by data. */
typedef struct bale_chunk {
    bale_bytes header;
    bale_bytes data;
} bale_chunk;

uint32_t bale_abi_version(void);

/*
 * Sender: scan the inputs in steps, then serve chunks. Cancel by destroying the scan. Starting
 * does not read the inputs; the steps list them and then hash them.
 */

typedef struct bale_scan bale_scan;
typedef struct bale_source bale_source;

typedef struct bale_scan_progress {
    uint64_t bytes;
    uint64_t total_bytes;
    uint64_t total_entries;
    bool listed; /* until then the totals keep growing */
} bale_scan_progress;

bale_status bale_scan_start(
    const bale_input* inputs,
    size_t input_count,
    const bale_transfer_options* options,
    bale_scan** scan,
    bale_error* error
);
bale_status bale_scan_step(bale_scan* scan, bool* done, bale_error* error);
bale_scan_progress bale_scan_get_progress(const bale_scan* scan);
/* The source is independent of the scan, which can only be destroyed afterwards. */
bale_status bale_scan_finish(bale_scan* scan, bale_source** source, bale_error* error);
void bale_scan_destroy(bale_scan* scan);

/* The manifest and skipped paths live as long as the source. */
bale_bytes bale_source_get_manifest(const bale_source* source);
bale_totals bale_source_get_totals(const bale_source* source);
size_t bale_source_skipped_count(const bale_source* source);
bale_skipped bale_source_skipped_at(const bale_source* source, size_t index);
/* keys stay valid until the next decode. */
bale_status bale_source_decode_want(
    bale_source* source,
    const uint8_t* want,
    size_t want_size,
    const bale_chunk_key** keys,
    size_t* key_count,
    bale_error* error
);
/* The chunk stays valid until the next read. */
bale_status bale_source_read(
    bale_source* source,
    const bale_chunk_key* key,
    bale_chunk* chunk,
    bale_error* error
);
void bale_source_destroy(bale_source* source);

/* Receiver of a manifest transfer, resumable through state_directory. */

typedef struct bale_receiver bale_receiver;

typedef struct bale_receive_progress {
    uint64_t total_entries;
    uint64_t total_bytes;
    uint64_t total_chunks;
    uint64_t total_chunk_bytes;
    uint64_t missing_chunks;
    uint64_t missing_bytes;
} bale_receive_progress;

typedef struct bale_write_progress {
    uint64_t extracted;
    uint64_t skipped;
    uint64_t unchanged; /* existing identical files and links left as they were */
    uint64_t bytes;
} bale_write_progress;

typedef enum bale_chunk_outcome {
    BALE_CHUNK_STORED = 0,
    BALE_CHUNK_ALREADY_HELD = 1
} bale_chunk_outcome;

typedef struct bale_seed_progress {
    uint64_t files;
    uint64_t bytes;
    uint64_t reused_chunks;
    uint64_t reused_bytes;
    uint64_t skipped;
} bale_seed_progress;

/* manifest is copied. */
bale_status bale_receiver_open(
    const char* state_directory,
    const uint8_t* manifest,
    size_t manifest_size,
    const bale_limits* limits,
    bale_receiver** receiver,
    bale_error* error
);
/* Must report done before seed, want, accept or commit. */
bale_status bale_receiver_resume(bale_receiver* receiver, bool* done, bale_error* error);
bale_receive_progress bale_receiver_get_progress(const bale_receiver* receiver);
/*
 * Optional, before want: copies into the state every chunk of the manifest found in these local
 * files and directories, typically an earlier destination. Symlinks are not followed and
 * unreadable paths are skipped. Cancel by no longer stepping; chunks already found are kept.
 * want shows what was found, so pass only content the sender is allowed to probe for.
 */
bale_status bale_receiver_seed_start(
    bale_receiver* receiver,
    const char* const* paths,
    size_t path_count,
    bale_error* error
);
bale_status bale_receiver_seed_step(bale_receiver* receiver, bool* done, bale_error* error);
bale_seed_progress bale_receiver_get_seed_progress(const bale_receiver* receiver);
bale_status bale_receiver_want(bale_receiver* receiver, bale_bytes* want, bale_error* error);
bale_status bale_receiver_accept(
    bale_receiver* receiver,
    const uint8_t* message,
    size_t message_size,
    bale_chunk_outcome* outcome,
    bale_error* error
);
bale_status bale_receiver_commit_start(
    bale_receiver* receiver,
    const char* destination,
    const bale_extract_policy* policy,
    bale_error* error
);
/*
 * A successful commit removes the stored state. A failed one ends the commit and may be started
 * again.
 */
bale_status bale_receiver_commit_step(bale_receiver* receiver, bool* done, bale_error* error);
bale_write_progress bale_receiver_get_commit_progress(const bale_receiver* receiver);
bale_status bale_receiver_discard(bale_receiver* receiver, bale_error* error);
/* Keeps the stored state for a later resume. */
void bale_receiver_destroy(bale_receiver* receiver);

/* Partial state left in a state directory by receivers that did not commit. */

typedef struct bale_state_list bale_state_list;

typedef struct bale_state {
    const char* name; /* file name within the state directory, lives as long as the list */
    uint64_t size;
    int64_t last_used_unix_seconds;
} bale_state;

typedef struct bale_pruned_states {
    uint64_t states;
    uint64_t bytes;
} bale_pruned_states;

/* A missing directory gives an empty list. */
bale_status
bale_state_list_open(const char* state_directory, bale_state_list** list, bale_error* error);
size_t bale_state_list_count(const bale_state_list* list);
bale_state bale_state_list_at(const bale_state_list* list, size_t index);
void bale_state_list_destroy(bale_state_list* list);
/*
 * Removes every state unused for at least minimum_age_seconds that no receiver has open; zero
 * removes all of those. pruned may be NULL.
 */
bale_status bale_state_prune(
    const char* state_directory,
    uint64_t minimum_age_seconds,
    bale_pruned_states* pruned,
    bale_error* error
);

/* Streamed transfer, for sources whose manifest is not known up front. */

typedef struct bale_stream_writer bale_stream_writer;

typedef enum bale_entry_kind {
    BALE_ENTRY_FILE = 1,
    BALE_ENTRY_DIRECTORY = 2,
    BALE_ENTRY_SYMLINK = 3
} bale_entry_kind;

typedef struct bale_entry {
    const char* path;
    const char* target;
    int64_t mtime_nanoseconds;
    uint32_t mode;
    uint32_t kind;
    bool has_mtime;
    bool has_mode;
} bale_entry;

/* An empty record means none was produced. Otherwise send record, then the chunk message. */
typedef struct bale_stream_chunk {
    bale_bytes record;
    bale_chunk chunk;
} bale_stream_chunk;

/* options->workers is ignored. */
bale_status bale_stream_writer_open(
    const bale_transfer_options* options,
    bale_stream_writer** writer,
    bale_error* error
);
bale_status
bale_stream_writer_start(bale_stream_writer* writer, bale_bytes* record, bale_error* error);
bale_status bale_stream_writer_add(
    bale_stream_writer* writer,
    const bale_entry* entry,
    bale_bytes* record,
    bale_error* error
);
/*
 * Consumes from *data until one chunk is complete or *size reaches zero; call again while *size is
 * not zero. chunk->chunk.data may point into the caller's input, which must outlive its use.
 */
bale_status bale_stream_writer_write(
    bale_stream_writer* writer,
    const uint8_t** data,
    size_t* size,
    bale_stream_chunk* chunk,
    bale_error* error
);
/* Call before bale_stream_writer_end_file to emit the last partial chunk. */
bale_status
bale_stream_writer_flush(bale_stream_writer* writer, bale_stream_chunk* chunk, bale_error* error);
bale_status
bale_stream_writer_end_file(bale_stream_writer* writer, bale_bytes* record, bale_error* error);
bale_status
bale_stream_writer_finish(bale_stream_writer* writer, bale_bytes* record, bale_error* error);
void bale_stream_writer_destroy(bale_stream_writer* writer);

typedef struct bale_stream_receiver bale_stream_receiver;

typedef struct bale_stream_progress {
    bale_totals announced;
    bale_write_progress written;
    bool awaiting_chunk;
    bool finished;
} bale_stream_progress;

bale_status bale_stream_receiver_open(
    const char* destination,
    const bale_extract_policy* policy,
    bale_stream_receiver** receiver,
    bale_error* error
);
bale_status bale_stream_receiver_accept(
    bale_stream_receiver* receiver,
    const uint8_t* record,
    size_t record_size,
    bale_error* error
);
bale_status bale_stream_receiver_accept_chunk(
    bale_stream_receiver* receiver,
    const uint8_t* message,
    size_t message_size,
    bale_error* error
);
bale_stream_progress bale_stream_receiver_get_progress(const bale_stream_receiver* receiver);
void bale_stream_receiver_destroy(bale_stream_receiver* receiver);

/*
 * Receiving from peers that do not speak the transfer protocol. Everything written goes through the
 * extract policy and each file appears only once complete. A failed or destroyed extraction leaves
 * the entries finished before it.
 */

/* A received ZIP, as stock Magic Wormhole sends folders. */
typedef struct bale_zip bale_zip;

typedef struct bale_zip_totals {
    uint64_t entries;
    uint64_t files;
    uint64_t bytes; /* uncompressed; extraction never writes more */
} bale_zip_totals;

/* Reads the directory only, refusing unsafe names and totals over limits. */
bale_status
bale_zip_open(const char* path, const bale_limits* limits, bale_zip** zip, bale_error* error);
bale_zip_totals bale_zip_get_totals(const bale_zip* zip);
bale_status bale_zip_extract_start(
    bale_zip* zip,
    const char* destination,
    const bale_extract_policy* policy,
    bale_error* error
);
bale_status bale_zip_extract_step(bale_zip* zip, bool* done, bale_error* error);
bale_write_progress bale_zip_get_progress(const bale_zip* zip);
void bale_zip_destroy(bale_zip* zip);

/*
 * An AirDrop upload body: cpio (odc or newc), plain, gzip or DVZip, told apart by its first bytes.
 * Push it as it arrives; cancel by destroying. Totals announced by the sender are not part of the
 * body, so bound them through policy->limits.
 */
typedef struct bale_upload bale_upload;

bale_status bale_upload_open(
    const char* destination,
    const bale_extract_policy* policy,
    bale_upload** upload,
    bale_error* error
);
bale_status
bale_upload_write(bale_upload* upload, const uint8_t* data, size_t size, bale_error* error);
/* Call at the end of the body; fails if it was cut short. */
bale_status bale_upload_finish(bale_upload* upload, bale_error* error);
bale_write_progress bale_upload_get_progress(const bale_upload* upload);
void bale_upload_destroy(bale_upload* upload);

/*
 * Single entries named by an untrusted peer. begin takes a relative path with '/' separators; a
 * directory or symlink is created by begin but still needs commit. abort and destroy drop an
 * uncommitted file. finish applies directory times. Under BALE_OVERWRITE_NEVER the data of an
 * existing file is compared as it arrives, so a difference fails write or commit.
 */
typedef struct bale_destination bale_destination;

bale_status bale_destination_open(
    const char* directory,
    const bale_extract_policy* policy,
    bale_destination** destination,
    bale_error* error
);
bale_status
bale_destination_begin(bale_destination* destination, const bale_entry* entry, bale_error* error);
bale_status bale_destination_write(
    bale_destination* destination,
    const uint8_t* data,
    size_t size,
    bale_error* error
);
bale_status bale_destination_commit(bale_destination* destination, bale_error* error);
bale_status bale_destination_abort(bale_destination* destination, bale_error* error);
bale_status bale_destination_finish(bale_destination* destination, bale_error* error);
bale_write_progress bale_destination_get_progress(const bale_destination* destination);
void bale_destination_destroy(bale_destination* destination);

/* Archives of files and folders for peers that do not speak the transfer protocol. */

typedef struct bale_pack bale_pack;

typedef enum bale_pack_compression {
    BALE_PACK_DVZIP = 0,
    BALE_PACK_GZIP = 1
} bale_pack_compression;

/* data is borrowed for the call. A nonzero return fails the pack with BALE_ERROR_ABORTED. */
typedef int (*bale_sink)(void* context, const uint8_t* data, size_t size);

typedef struct bale_pack_progress {
    uint64_t bytes;
    uint64_t total_bytes;
    uint64_t total_files;
    uint64_t total_entries;
    uint64_t output_bytes; /* for ZIP, known once the pack is done */
    bool listed; /* until then the totals keep growing */
} bale_pack_progress;

/*
 * Starting a pack does not read the inputs; the first steps list them. Cancel by destroying the
 * pack.
 */

/*
 * output_path must not exist; it is removed if the pack is destroyed before it is done. Common ZIP
 * readers write symlink entries as plain files, so a link to a file inside the inputs is packed as
 * a copy of that file and any other link is reported as skipped.
 */
bale_status bale_pack_zip_start(
    const bale_input* inputs,
    size_t input_count,
    const char* output_path,
    const bale_limits* limits,
    bale_pack** pack,
    bale_error* error
);
/* cpio as AirDrop uploads it. The sink runs on the thread calling bale_pack_step. */
bale_status bale_pack_cpio_start(
    const bale_input* inputs,
    size_t input_count,
    uint32_t compression,
    bale_sink sink,
    void* sink_context,
    const bale_limits* limits,
    bale_pack** pack,
    bale_error* error
);
bale_status bale_pack_step(bale_pack* pack, bool* done, bale_error* error);
bale_pack_progress bale_pack_get_progress(const bale_pack* pack);
/* Complete once the inputs are listed. Skipped paths live as long as the pack. */
size_t bale_pack_skipped_count(const bale_pack* pack);
bale_skipped bale_pack_skipped_at(const bale_pack* pack, size_t index);
void bale_pack_destroy(bale_pack* pack);

/*
 * The entries of a manifest, for showing what is offered before a receiver is opened. Nothing is
 * written. A sender passes the bytes of bale_source_get_manifest.
 */

typedef struct bale_manifest bale_manifest;

/* SECURITY: paths are validated; entry.target is the sender's text and may point anywhere. */
typedef struct bale_manifest_entry {
    bale_entry entry;
    uint64_t size;
} bale_manifest_entry;

/* data is only read during the call. */
bale_status bale_manifest_open(
    const uint8_t* data,
    size_t size,
    const bale_limits* limits,
    bale_manifest** manifest,
    bale_error* error
);
bale_totals bale_manifest_get_totals(const bale_manifest* manifest);
size_t bale_manifest_entry_count(const bale_manifest* manifest);
/* Entries are in path byte order; their strings live as long as the manifest. */
bale_manifest_entry bale_manifest_entry_at(const bale_manifest* manifest, size_t index);
void bale_manifest_destroy(bale_manifest* manifest);

#ifdef __cplusplus
}
#endif

#endif
