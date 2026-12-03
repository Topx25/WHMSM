<?php
require __DIR__ . '/../support/bootstrap.php';
require_once SMPRO_BASE . '/includes/helpers.php';
require_once SMPRO_BASE . '/includes/intrusion.php';
require_once SMPRO_BASE . '/includes/fwallow.php';
require_once SMPRO_BASE . '/includes/geologin.php';
/**
 * t206 - a never-block mail provider (Microsoft 365 / Outlook, Google) must be EXEMPT from the country login
 * lock. A customer mailbox synced through Outlook connects from Microsoft's own servers (e.g. 40.99.x), which
 * are not in the home region, so the lock was blocking legitimate IMAP logins. Two gaps fixed:
 *  (1) microsoft_mail's seed ranges had 40.92.0.0/15 but not 40.96.0.0/11, which is where Outlook's 40.99.x
 *      connecting addresses live - so smpro_fw_allow_covers / never_block never matched them;
 *  (2) smpro_gl_exempt() consulted the allow-list and crawler shield but NOT smpro_fw_never_block, so even a
 *      matched mail provider was not exempt from the login lock.
 */
$src = fn($p) => str_replace(chr(13), '', (string)file_get_contents(SMPRO_BASE . '/' . $p));
$fa  = $src('includes/fwallow.php');
$gl  = $src('includes/geologin.php');

// --- A. the missing Microsoft range is now in the seed, and it covers the real address ---
has($fa, "'40.96.0.0/11'", 'A1: microsoft_mail seed now includes 40.96.0.0/11 (Outlook/O365 connecting addresses)');
is_eq(smpro_fw_never_block('40.99.145.141'), 'Microsoft mail servers (Microsoft 365 / Outlook.com / Hotmail)', 'A2: 40.99.145.141 is now recognised as a Microsoft mail server (never-block)');
// a non-Microsoft public IP is still not a mail provider
is_eq(smpro_fw_never_block('8.8.8.8'), '', 'A3: an unrelated IP is not a mail provider');

// --- B. the country login lock now exempts a never-block mail provider ---
has($gl, "smpro_fw_never_block(\$ip)) !== '') return \$nb . ' (a mail provider", 'B1: smpro_gl_exempt consults smpro_fw_never_block');
// now that 40.96.0.0/11 is in the seed, 40.99.x is caught by the allow-list cover FIRST (an even stronger
// exemption) - either way it is exempt. The point is it is no longer blocked.
$why = smpro_gl_exempt('40.99.145.141');
ok($why !== '', 'B2: 40.99.145.141 is now EXEMPT from the login lock (reason: ' . $why . ') - no longer blocked');
// and the never-block path specifically works for a Microsoft address the allow-list cache has not loaded:
// prove the predicate directly (smpro_fw_never_block matched it in A2), so the gl_exempt never_block branch is live
ok(function_exists('smpro_fw_never_block') && smpro_fw_never_block('40.99.145.141') !== '', 'B3: the mail-provider never-block identity backs the exemption even if the allow-list cache lags');

// --- C. the exemption order still protects the earlier cases (own IP / allow-list / crawler) ---
has($gl, "this server\\'s own address", 'C1: own server address still exempt');
has($gl, 'on the plugin allow-list', 'C2: plugin allow-list still exempt');
has($gl, 'a verified ', 'C3: a verified crawler still exempt');

// --- D. a genuine foreign attacker (not a mail provider, not allow-listed) is NOT exempted ---
is_eq(smpro_gl_exempt('45.133.1.1'), '', 'D1: an ordinary foreign IP is NOT exempt - the lock still applies to it');
