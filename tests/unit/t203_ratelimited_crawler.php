<?php
require __DIR__ . '/../support/bootstrap.php';
require_once SMPRO_BASE . '/includes/helpers.php';
require_once SMPRO_BASE . '/includes/fwallow.php';
require_once SMPRO_BASE . '/includes/intrusion.php';
/**
 * t203 - a verified indexing/preview bot (Facebook, Google, Bing) that only trips the per-IP RATE LIMIT shows up
 * in the WAF log as HTTP 429. The classifier counted that 429 the same as a block, so a legitimate crawler read
 * as a "WAF Block (other)" attacker on perfectly ordinary URLs (/item/, /tag/). This labels such an event
 * "Rate-limited (crawler)" and keeps it out of every attack count - but STRICTLY, so a real probe is untouched:
 * the code must be EXACTLY 429, and the IP must be provably inside the crawler's PUBLISHED ranges (not a spoofable
 * UA, not merely "on Google Cloud"). The Google-Cloud box scanning for /.env (404) must stay an attack.
 */
$src = fn($p) => str_replace(chr(13), '', (string)file_get_contents(SMPRO_BASE . '/' . $p));
$in  = $src('includes/intrusion.php');

// --- A. the helper exists and is strict about the HTTP code ---
ok(function_exists('smpro_im_ratelimited_crawler'), 'A1: smpro_im_ratelimited_crawler() is defined');
is_eq(smpro_im_ratelimited_crawler('8.8.8.8', 404), '', 'A2: a 404 is never a rate-limited crawler (only 429)');
is_eq(smpro_im_ratelimited_crawler('8.8.8.8', 403), '', 'A3: a 403 is never a rate-limited crawler');
is_eq(smpro_im_ratelimited_crawler('8.8.8.8', 200), '', 'A4: a 200 is never a rate-limited crawler');

// --- B. verification is by PUBLISHED RANGE, not UA or ASN ---
// force a known meta-range IP via the real allow-list covers (if the ranges are loaded); otherwise assert the
// source wiring, since the sandbox may carry no range data.
$metaName = smpro_im_ratelimited_crawler('8.8.8.8', 429);   // 8.8.8.8 is not in any crawler range -> ''
is_eq($metaName, '', 'B1: an address outside every crawler range is NOT a rate-limited crawler, even at 429');
has($in, 'smpro_fw_allow_covers($ip)', 'B2: it verifies the IP against published crawler ranges');
has($in, "'googlebot' => 'Googlebot', 'meta' => 'Facebook / Meta', 'bingbot' => 'Bingbot', 'openai' => 'OpenAI (GPTBot)'", 'B3: only genuine indexing/preview bots are eligible (no mail/CDN range)');

// --- C. the classifier only re-labels a "WAF Block (other)", never a real attack type ---
has($in, "elseif (\$cur['kind'] === 'WAF Block (other)' && (\$cwl = smpro_im_ratelimited_crawler", 'C1: re-label applies ONLY to an otherwise-unclassified WAF block');
// a real attack kind is set BEFORE this branch and is never touched
is_eq(smpro_im_classify('attack-sqli union select'), 'SQL Injection', 'C2: a real SQLi is still SQL Injection (unaffected)');
is_eq(smpro_im_classify('sensitive file .env'), 'Sensitive File Access', 'C3: a /.env probe is still Sensitive File Access (the Google-Cloud scanner case) - NOT a crawler');

// --- D. a rate-limited crawler is kept OUT of attack counts (monitor), despite its 429 code ---
is_eq(smpro_im_is_monitor(['kind' => 'Rate-limited (crawler)', 'code' => 429, 'severity' => 'notice']), true,
    'D1: a Rate-limited (crawler) event is a monitor event (excluded from attack counts) even at code 429');
// a real 429-less attack is still NOT a monitor
is_eq(smpro_im_is_monitor(['kind' => 'Sensitive File Access', 'code' => 404, 'severity' => 'critical']), false,
    'D2: a critical /.env probe is NOT a monitor - it stays an attack');
// the crawler branch also caps severity at notice
has($in, "\$cur['severity'] = 'notice'", 'D3: a known good bot is never recorded above notice severity');
