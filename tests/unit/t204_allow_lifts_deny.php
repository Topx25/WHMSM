<?php
require __DIR__ . '/../support/bootstrap.php';
require_once SMPRO_BASE . '/includes/helpers.php';
require_once SMPRO_BASE . '/includes/intrusion.php';
/**
 * t204 - the Reports-Center / Firewall "Allow" button must actually LIFT the block, not just add an allow entry.
 * A residential customer IP auto-blocked by the Intrusion Monitor (csf.deny "smpro Intrusion Monitor") stayed
 * BLOCKED after Allow, with a green "allow ok" banner, because smpro_im_allow_ip() ran `csf -dr` blind: no check
 * that the deny was actually gone, no handling of a duplicate deny line, and no lift from other engines
 * (Imunify360 etc.). This proves the allow path now verifies the deny is gone and reports failure honestly.
 */
$src = fn($p) => str_replace(chr(13), '', (string)file_get_contents(SMPRO_BASE . '/' . $p));
$in  = $src('includes/intrusion.php');

// --- A. the allow path verifies the deny actually went, and retries / strips duplicates ---
has($in, 'smpro_csf_denied($ip)', 'A1: it checks whether the IP is really still denied in CSF');
has($in, "for (\$i = 0; \$i < 3 && smpro_csf_denied(\$ip); \$i++)", 'A2: it re-runs csf -dr while the IP is still denied (duplicate deny lines)');
has($in, "file('/etc/csf/csf.deny', FILE_IGNORE_NEW_LINES)", 'A3: ...then strips every matching line from csf.deny by hand if csf is a no-op');
has($in, "'CSF unblock FAILED (still in csf.deny)'", 'A4: it reports the failure honestly instead of a false "ok"');

// --- B. it lifts the block from OTHER engines too (Imunify360 / iptables / nft), not just CSF ---
has($in, 'smpro_fw_unblock_engines($ip)', 'B1: it lifts the block from every other firewall engine');
ok(function_exists('smpro_fw_unblock_engines'), 'B2: that engine-unblock helper exists');

// --- C. the function's ok flag reflects the REAL deny state, not just "we tried" ---
has($in, "\$stillDenied = function_exists('smpro_csf_denied') && smpro_csf_denied(\$ip);", 'C1: it re-reads the deny state at the end');
has($in, "return ['ok'=> !\$stillDenied,", 'C2: ok is false when the IP is still blocked (no more green banner over a live block)');

// --- D. a bad IP is still rejected safely ---
is_eq(smpro_im_allow_ip('not-an-ip')['ok'], false, 'D1: an invalid IP returns ok=false');

// --- E. the Allow still records the plugin allowlist (so auto-block refuses it afterwards) ---
has($in, "\$parts = ['plugin allowlist'];", 'E1: the IP is added to the plugin allowlist (auto-block then refuses to re-deny it)');
