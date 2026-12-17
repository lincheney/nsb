import re
import subprocess
import tempfile
import unittest
from pathlib import Path

NSB = Path(__file__).resolve().parent / 'nsb'
TIMEOUT = 90

ALLOW_ALL = 'allow:~all'


def run_nsb(specs, command, *options):
    args = [str(NSB)]
    for spec in specs:
        args.append(f'--set=nsb_spec={spec}')
    args += options
    args += ['--', *command]
    return subprocess.run(args, capture_output=True, text=True, timeout=TIMEOUT)


def curl_cmd(url, *extra):
    return ['curl', '-sS', '-o', '/dev/null', '-w', '%{http_code}', '--max-time', '20', *extra, url]


class NsbTestCase(unittest.TestCase):

    def http(self, specs, url, *extra, options=()):
        return run_nsb(specs, curl_cmd(url, *extra), *options)

    def assertHttpOk(self, proc):
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotEqual(proc.stdout.strip(), '000')

    def assertHttpBlocked(self, proc):
        self.assertNotEqual(proc.returncode, 0, proc.stdout)

    def dns(self, specs, name, qtype='A', options=()):
        cmd = ['dig', '@1.1.1.1', '-t', qtype, name, '+tries=1', '+time=10', '+noall', '+comments']
        proc = run_nsb(specs, cmd, *options)
        match = re.search(r'status: (\w+).*?ANSWER: (\d+)', proc.stdout, re.DOTALL)
        if proc.returncode != 0 or not match:
            return None, None
        return match.group(1), int(match.group(2))

    def assertDnsOk(self, result):
        status, ancount = result
        self.assertEqual(status, 'NOERROR')
        self.assertGreater(ancount, 0)

    def assertDnsBlocked(self, result):
        self.assertEqual(result[0], 'NXDOMAIN')


class TestDefaults(NsbTestCase):

    def test_default_policy_blocks_http(self):
        self.assertHttpBlocked(self.http([], 'http://google.com'))

    def test_default_policy_blocks_dns(self):
        self.assertDnsBlocked(self.dns([], 'google.com'))

    def test_default_policy_blocks_https(self):
        self.assertHttpBlocked(self.http([], 'https://google.com'))

    def test_default_policy_blocks_http_direct_ip(self):
        options = ('--set=nsb_allow_direct_ip=0.0.0.0/0',)
        self.assertHttpBlocked(self.http([], 'http://1.1.1.1', options=options))

    def test_default_policy_blocks_https_direct_ip(self):
        options = ('--set=nsb_allow_direct_ip=0.0.0.0/0',)
        self.assertHttpBlocked(self.http([], 'https://1.1.1.1', options=options))

    def test_allow_all_http_direct_ip(self):
        options = ('--set=nsb_allow_direct_ip=0.0.0.0/0',)
        self.assertHttpOk(self.http([ALLOW_ALL], 'http://1.1.1.1', options=options))

    def test_allow_all_http_direct_ip_non_443(self):
        options = ('--set=nsb_allow_direct_ip=0.0.0.0/0',)
        self.assertHttpOk(self.http([ALLOW_ALL], 'http://1.1.1.1:8080', options=options))

    def test_allow_all_https_direct_ip(self):
        options = ('--set=nsb_allow_direct_ip=0.0.0.0/0',)
        self.assertHttpOk(self.http([ALLOW_ALL], 'https://1.1.1.1', options=options))

    def test_allow_all_https_direct_ip_non_443(self):
        options = ('--set=nsb_allow_direct_ip=0.0.0.0/0',)
        self.assertHttpOk(self.http([ALLOW_ALL], 'https://1.1.1.1:8443', options=options))

    def test_allow_all_http(self):
        self.assertHttpOk(self.http([ALLOW_ALL], 'http://google.com'))

    def test_allow_all_https(self):
        self.assertHttpOk(self.http([ALLOW_ALL], 'https://google.com'))

    def test_allow_all_dns(self):
        self.assertDnsOk(self.dns([ALLOW_ALL], 'google.com'))


class TestDomainMatcher(NsbTestCase):

    def test_d_blocks_dns(self):
        specs = ['block:~d google.com', ALLOW_ALL]
        self.assertDnsBlocked(self.dns(specs, 'google.com'))

    def test_d_allows_other_dns(self):
        specs = ['block:~d google.com', ALLOW_ALL]
        self.assertDnsOk(self.dns(specs, 'example.com'))

    def test_d_is_case_insensitive(self):
        specs = ['block:~d GOOGLE.COM', ALLOW_ALL]
        self.assertDnsBlocked(self.dns(specs, 'google.com'))

    def test_d_regex(self):
        specs = ['block:~d ^goo.*le\\.com$', ALLOW_ALL]
        self.assertDnsBlocked(self.dns(specs, 'google.com'))

    def test_d_blocks_http(self):
        specs = ['block:~d google.com', ALLOW_ALL]
        self.assertHttpBlocked(self.http(specs, 'http://google.com'))

    def test_d_blocks_https(self):
        specs = ['block:~d google.com', ALLOW_ALL]
        self.assertHttpBlocked(self.http(specs, 'https://google.com'))

    def test_d_allows_other_http(self):
        specs = ['block:~d google.com', ALLOW_ALL]
        self.assertHttpOk(self.http(specs, 'http://example.com'))

    def test_d_matches_via_dns_cache_for_http(self):
        # dns is allowed (only http flows are blocked) but http must still match by the cached name
        specs = ['block:~http & ~d google.com', ALLOW_ALL]
        self.assertDnsOk(self.dns(specs, 'google.com'))
        self.assertHttpBlocked(self.http(specs, 'http://google.com'))


class TestDnsTypeMatcher(NsbTestCase):

    def test_dnst_blocks_matching_type(self):
        specs = ['block:~dnst ^AAAA$', ALLOW_ALL]
        self.assertDnsBlocked(self.dns(specs, 'google.com', qtype='AAAA'))

    def test_dnst_allows_other_type(self):
        specs = ['block:~dnst ^AAAA$', ALLOW_ALL]
        self.assertDnsOk(self.dns(specs, 'google.com', qtype='A'))

    def test_dnst_does_not_affect_http(self):
        specs = ['block:~dnst ^AAAA$', ALLOW_ALL]
        self.assertHttpOk(self.http(specs, 'http://google.com'))


class TestDstipMatcher(NsbTestCase):
    DIRECT = ('--set=nsb_allow_direct_ip=0.0.0.0/0',)

    def test_dstip_blocks_matching_ip(self):
        specs = ['block:~dstip 1.1.1.1/32', ALLOW_ALL]
        self.assertHttpBlocked(self.http(specs, 'http://1.1.1.1', options=self.DIRECT))

    def test_dstip_allows_other_ip(self):
        specs = ['block:~dstip 8.8.8.8/32', ALLOW_ALL]
        self.assertHttpOk(self.http(specs, 'http://1.1.1.1', options=self.DIRECT))

    def test_dstip_subnet(self):
        specs = ['block:~dstip 1.1.1.0/24', ALLOW_ALL]
        self.assertHttpBlocked(self.http(specs, 'http://1.1.1.1', options=self.DIRECT))


class TestProtoMatcher(NsbTestCase):

    def test_proto_udp_blocks_dns(self):
        specs = ['block:~proto udp', ALLOW_ALL]
        self.assertDnsBlocked(self.dns(specs, 'google.com'))

    def test_proto_udp_allows_http(self):
        specs = ['block:~proto udp', ALLOW_ALL]
        options = ('--set=nsb_allow_direct_ip=0.0.0.0/0',)
        self.assertHttpOk(self.http(specs, 'http://1.1.1.1', options=options))

    def test_proto_tcp_blocks_http(self):
        specs = ['block:~proto tcp', ALLOW_ALL]
        self.assertHttpBlocked(self.http(specs, 'http://google.com'))

    def test_proto_tcp_allows_dns(self):
        specs = ['block:~proto tcp', ALLOW_ALL]
        self.assertDnsOk(self.dns(specs, 'google.com'))


class TestQuicMatcher(NsbTestCase):

    def setUp(self):
        out = subprocess.run(['curl', '-V'], capture_output=True, text=True).stdout
        if 'HTTP3' not in out:
            raise unittest.SkipTest('curl lacks HTTP3 support')

    def test_quic_allowed_with_allow_all(self):
        self.assertHttpOk(self.http([ALLOW_ALL], 'https://google.com', '--http3-only'))

    def test_quic_blocked(self):
        specs = ['block:~quic', ALLOW_ALL]
        self.assertHttpBlocked(self.http(specs, 'https://google.com', '--http3-only'))

    def test_quic_block_does_not_affect_tcp_https(self):
        specs = ['block:~quic', ALLOW_ALL]
        self.assertHttpOk(self.http(specs, 'https://google.com', '--http2'))

    def test_quic_block_does_not_affect_dns(self):
        specs = ['block:~quic', ALLOW_ALL]
        self.assertDnsOk(self.dns(specs, 'google.com'))

    def test_quic_blocked_by_domain(self):
        specs = ['block:~quic & ~d google.com', ALLOW_ALL]
        self.assertHttpBlocked(self.http(specs, 'https://google.com', '--http3-only'))


class TestMitmproxyFilters(NsbTestCase):

    def test_method_blocks(self):
        specs = ['block:~m GET', ALLOW_ALL]
        self.assertHttpBlocked(self.http(specs, 'http://google.com'))

    def test_method_allows_other(self):
        specs = ['block:~m POST', ALLOW_ALL]
        self.assertHttpOk(self.http(specs, 'http://google.com'))

    def test_method_blocks_post(self):
        specs = ['block:~m POST', ALLOW_ALL]
        self.assertHttpBlocked(self.http(specs, 'http://google.com', '-d', 'x=1'))

    def test_url_filter(self):
        specs = ['block:~u google.com/search', ALLOW_ALL]
        self.assertHttpBlocked(self.http(specs, 'http://google.com/search'))

    def test_url_filter_other_path(self):
        specs = ['block:~u google.com/search', ALLOW_ALL]
        self.assertHttpOk(self.http(specs, 'http://google.com/'))

    def test_bare_word_matches_url(self):
        specs = ['block:google.com/search', ALLOW_ALL]
        self.assertHttpBlocked(self.http(specs, 'http://google.com/search'))

    def test_request_header_filter(self):
        specs = ['block:~hq X-Nsb-Test', ALLOW_ALL]
        self.assertHttpBlocked(self.http(specs, 'http://google.com', '-H', 'X-Nsb-Test: 1'))

    def test_request_header_filter_absent(self):
        specs = ['block:~hq X-Nsb-Test', ALLOW_ALL]
        self.assertHttpOk(self.http(specs, 'http://google.com'))

    def test_http_filter_blocks_http_not_dns(self):
        specs = ['block:~http', ALLOW_ALL]
        self.assertDnsOk(self.dns(specs, 'google.com'))
        self.assertHttpBlocked(self.http(specs, 'http://google.com'))


class TestBooleanOperators(NsbTestCase):

    def test_and_both_match(self):
        specs = ['block:~d google.com & ~m GET', ALLOW_ALL]
        self.assertHttpBlocked(self.http(specs, 'http://google.com'))

    def test_and_one_fails(self):
        specs = ['block:~d google.com & ~m POST', ALLOW_ALL]
        self.assertHttpOk(self.http(specs, 'http://google.com'))

    def test_or_first(self):
        specs = ['block:~d google.com | ~d example.com', ALLOW_ALL]
        self.assertDnsBlocked(self.dns(specs, 'google.com'))

    def test_or_second(self):
        specs = ['block:~d google.com | ~d example.com', ALLOW_ALL]
        self.assertDnsBlocked(self.dns(specs, 'example.com'))

    def test_or_neither(self):
        specs = ['block:~d google.com | ~d example.com', ALLOW_ALL]
        self.assertDnsOk(self.dns(specs, 'wikipedia.org'))

    def test_not(self):
        specs = ['block:!~d google.com', ALLOW_ALL]
        self.assertDnsOk(self.dns(specs, 'google.com'))
        self.assertDnsBlocked(self.dns(specs, 'example.com'))

    def test_brackets(self):
        specs = ['block:~dnst ^AAAA$ & (~d google.com | ~d example.com)', ALLOW_ALL]
        self.assertDnsBlocked(self.dns(specs, 'example.com', qtype='AAAA'))
        self.assertDnsOk(self.dns(specs, 'example.com', qtype='A'))
        self.assertDnsOk(self.dns(specs, 'wikipedia.org', qtype='AAAA'))


class TestRuleOrdering(NsbTestCase):

    def test_first_match_wins_allow(self):
        specs = ['allow:~d google.com', 'block:~all']
        self.assertDnsOk(self.dns(specs, 'google.com'))

    def test_first_match_wins_block(self):
        specs = ['block:~d google.com', ALLOW_ALL]
        self.assertDnsBlocked(self.dns(specs, 'google.com'))

    def test_allow_after_block_ignored(self):
        specs = ['block:~d google.com', 'allow:~d google.com', ALLOW_ALL]
        self.assertDnsBlocked(self.dns(specs, 'google.com'))

    def test_unmatched_is_blocked(self):
        specs = ['allow:~d google.com']
        self.assertDnsBlocked(self.dns(specs, 'example.com'))


class TestAskAction(NsbTestCase):

    def test_ask_cmd_allow(self):
        specs = ['ask:~http', ALLOW_ALL]
        self.assertHttpOk(self.http(specs, 'http://google.com', options=('--set=nsb_ask_cmd=exit 0',)))

    def test_ask_cmd_block(self):
        specs = ['ask:~http', ALLOW_ALL]
        self.assertHttpBlocked(self.http(specs, 'http://google.com', options=('--set=nsb_ask_cmd=exit 1',)))

    def test_ask_cmd_receives_description(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'out'
            specs = ['ask:~http', ALLOW_ALL]
            self.http(specs, 'http://google.com', options=(f'--set=nsb_ask_cmd=echo "$1" > {out}; exit 0',))
            self.assertIn('google.com', out.read_text())

    def test_ask_cmd_allow_dns(self):
        specs = ['ask:~d google.com', ALLOW_ALL]
        self.assertDnsOk(self.dns(specs, 'google.com', options=('--set=nsb_ask_cmd=exit 0',)))

    def test_ask_cmd_block_dns(self):
        specs = ['ask:~d google.com', ALLOW_ALL]
        self.assertDnsBlocked(self.dns(specs, 'google.com', options=('--set=nsb_ask_cmd=exit 1',)))


class TestInclude(NsbTestCase):

    def write_rules(self, tmp, text):
        path = Path(tmp) / 'rules'
        path.write_text(text)
        return path

    def test_include_applies_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_rules(tmp, 'block:~d google.com\nallow:~all\n')
            specs = [f'include:{path}']
            self.assertDnsBlocked(self.dns(specs, 'google.com'))
            self.assertDnsOk(self.dns(specs, 'example.com'))

    def test_include_skips_comments(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_rules(tmp, '# block:~all\nblock:~d google.com\nallow:~all\n')
            specs = [f'include:{path}']
            self.assertDnsOk(self.dns(specs, 'example.com'))


class TestDirectIp(NsbTestCase):

    def test_direct_ip_blocked_by_default(self):
        self.assertHttpBlocked(self.http([ALLOW_ALL], 'http://1.1.1.1'))

    def test_direct_ip_allowed_with_option(self):
        options = ('--set=nsb_allow_direct_ip=1.1.1.0/24',)
        self.assertHttpOk(self.http([ALLOW_ALL], 'http://1.1.1.1', options=options))

    def test_direct_ip_other_subnet_still_blocked(self):
        options = ('--set=nsb_allow_direct_ip=8.8.8.0/24',)
        self.assertHttpBlocked(self.http([ALLOW_ALL], 'http://1.1.1.1', options=options))


class TestDomainFronting(NsbTestCase):
    FRONT = ('-H', 'Host: example.com')

    def test_mismatched_host_header_blocked(self):
        self.assertHttpBlocked(self.http([ALLOW_ALL], 'http://google.com', *self.FRONT))

    def test_mismatched_host_header_allowed_when_disabled(self):
        options = ('--set=nsb_block_domain_fronting=false',)
        self.assertHttpOk(self.http([ALLOW_ALL], 'http://google.com', *self.FRONT, options=options))

    SNI_SCRIPT = (
        'ip=$(dig +short -t A google.com | tail -n1); '
        'curl -sSk -o /dev/null -w "%{http_code}" --max-time 20 --resolve example.com:443:$ip https://example.com'
    )

    def test_mismatched_sni_blocked(self):
        self.assertHttpBlocked(run_nsb([ALLOW_ALL], ['bash', '-c', self.SNI_SCRIPT]))

    def test_mismatched_sni_allowed_when_disabled(self):
        options = ('--set=nsb_block_domain_fronting=false',)
        self.assertHttpOk(run_nsb([ALLOW_ALL], ['bash', '-c', self.SNI_SCRIPT], *options))

    def test_matching_host_allowed(self):
        self.assertHttpOk(self.http([ALLOW_ALL], 'https://google.com'))

    def test_http_on_nonstandard_port_allowed(self):
        self.assertHttpOk(self.http([ALLOW_ALL], 'http://cloudflare.com:8080'))

    def test_https_on_nonstandard_port_allowed(self):
        self.assertHttpOk(self.http([ALLOW_ALL], 'https://cloudflare.com:8443'))

class TestRedirectAllDns(NsbTestCase):

    def test_dns_to_1111_is_answered(self):
        self.assertDnsOk(self.dns([ALLOW_ALL], 'google.com'))

    def test_dns_redirect_disabled_still_blocks(self):
        options = ('--set=nsb_redirect_all_dns=false',)
        specs = ['block:~d google.com', ALLOW_ALL]
        self.assertDnsBlocked(self.dns(specs, 'google.com', options=options))


class TestInvalidSpec(NsbTestCase):

    def test_unknown_action_blocks_everything(self):
        specs = ['bogus:~all', ALLOW_ALL]
        self.assertHttpBlocked(self.http(specs, 'http://google.com'))


if __name__ == '__main__':
    unittest.main()
