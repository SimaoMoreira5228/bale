const std = @import("std");
const sodium = @import("sodium");

test "the exported libsodium seals and opens a secretbox" {
    try std.testing.expect(sodium.sodium_init() >= 0);

    const key: [sodium.crypto_secretbox_KEYBYTES]u8 = @splat(1);
    const nonce: [sodium.crypto_secretbox_NONCEBYTES]u8 = @splat(2);
    const message = "saltus";

    var boxed: [message.len + sodium.crypto_secretbox_MACBYTES]u8 = undefined;
    try std.testing.expectEqual(0, sodium.crypto_secretbox_easy(&boxed, message, message.len, &nonce, &key));

    var opened: [message.len]u8 = undefined;
    try std.testing.expectEqual(0, sodium.crypto_secretbox_open_easy(&opened, &boxed, boxed.len, &nonce, &key));
    try std.testing.expectEqualStrings(message, &opened);
}
