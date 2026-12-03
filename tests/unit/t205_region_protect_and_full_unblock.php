<?php
require __DIR__ . '/../support/bootstrap.php';
require_once SMPRO_BASE . '/includes/helpers.php';
require_once SMPRO_BASE . '/includes/intrusion.php';
/**
 * t205 - two owner-reported rules:
 *  (1) an IP whose COUNTRY is in the home/whitelist region must never be AUTO-blocked (it is a customer). The
 *      intrusion scanner already honoured this, but several automatic callers (Bot Guard, Account Audit, Site
 *      Watch, Telegram) called smpro_im_block_ip() directly and skipped the check - so a home-region residential
 *      customer still got denied. The guard now lives in smpro_im_block_ip() itself (the one choke point), with a
 *      $force override for the deliberate manual Block button.
 *  (2) Allow / whitelist must lift the block from EVERYWHERE and every add-on - CSF, Imunify360/BitNinja/firewalld/
 *      ufw/iptables/nft AND cPHulk.
 */
$src = fn($p) => str_replace(chr(13), '', (string)file_get_contents(SMPRO_BASE . '/' . $p));
$in  = $src('includes/intrusion.php');
$hp  = $src('includes/helpers.php');

// --- A. the home-region guard is at the choke point, with a manual override ---
has($in, 'function smpro_im_block_ip($ip, $note = \'\', bool $force = false)', 'A1: smpro_im_block_ip takes a $force flag for the manual button');
has($in, "if (!\$force && function_exists('smpro_im_region_status') && smpro_im_region_status(\$ip) === 'core_protected')", 'A2: it refuses to AUTO-block a home-region residential IP');
has($in, "'region_protected'=>true", 'A3: the refusal is flagged so callers/UI can tell why');

// --- B. the MANUAL block buttons pass $force (a human decision overrides the protection) ---
has($src('modules/reports-center.php'), "smpro_im_block_ip(\$ip, 'reports-center', true)", 'B1: Reports Center manual Block passes $force=true');
has($src('modules/intrusion-monitor.php'), "smpro_im_block_ip(\$ip, 'manual block', true)", 'B2: Intrusion Monitor manual Block passes $force=true');

// --- C. datacenter IPs in the home region are NOT protected (region_status returns normal for them) ---
has($in, 'smpro_ip_is_datacenter($in)) return \'normal\'', 'C1: a datacenter/hosting IP is never "core_protected", even in the home country');

// --- D. an AUTO caller with no $force is now covered: Bot Guard / Account Audit still call without force ---
ok(substr_count($src('includes/botguard.php'), 'smpro_im_block_ip(') >= 1, 'D1: Bot Guard still calls block_ip (now guarded at the choke point, no per-caller fix needed)');

// --- E. Allow lifts the block from every engine INCLUDING cPHulk ---
has($hp, 'flush_cphulk_login_history_for_ips', 'E1: the engine-unblock helper clears cPHulk too');
has($hp, "\$done[] = 'cPHulk'", 'E2: ...and reports it');
has($hp, "\$done[] = 'Imunify360'", 'E3: Imunify360 is covered');
has($hp, "\$done[] = \$bin", 'E4: raw iptables is covered');
has($in, 'smpro_fw_unblock_engines($ip)', 'E5: smpro_im_allow_ip calls the full engine unblock');

// --- F. behavioural: a bad IP is safe; the region guard never crashes on an unknown geo ---
is_eq(smpro_im_block_ip('not-an-ip')['ok'], false, 'F1: invalid IP refused');
is_eq(smpro_im_region_status('not-an-ip'), 'normal', 'F2: region_status is safe on a bad IP');
