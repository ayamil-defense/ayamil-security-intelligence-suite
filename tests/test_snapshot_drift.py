"""Offline snapshot drift regression tests; synthetic non-routable evidence only."""
import copy
import http.client
import json
import threading
import unittest
from datetime import date, timedelta
from unittest.mock import patch

from suite.analyze import DRIFT_FIELDS, InputError, dispatch, snapshot_drift
from suite.server import LocalServer

SCOPE = 'example.test'


def snapshot(days_ago=0):
    return {
        'domain': SCOPE,
        'captured_on': (date.today() - timedelta(days=days_ago)).isoformat(),
        'dns': {'mx_count': 2, 'caa_count': 1, 'dnssec_validated': True,
                'spf': ['v=spf1 -all'], 'dmarc': ['v=DMARC1; p=reject'], 'dkim': []},
        'rdap': {'registered_on': '2020-01-01', 'expires_on': '2035-01-01',
                 'statuses': ['client transfer prohibited', 'synthetic status']},
        'hosting': {'ip': '2001:db8::1', 'asn': 64512, 'registry': 'unknown', 'country_code': 'ZZ'},
    }


def analyze(before, after, **overrides):
    req = {'module': 'snapshot_drift', 'domain': SCOPE, 'authorized': True,
           'payload': {'baseline': before, 'candidate': after}}
    req.update(overrides)
    return dispatch(req)


def facts(result):
    return result['report']['facts']


def check(result, code):
    return next(row for row in result['report']['checks'] if row['code'] == code)


class SnapshotDriftTests(unittest.TestCase):
    def test_identical_all_fields(self):
        res = analyze(snapshot(3), snapshot())
        self.assertEqual(facts(res)['fixed_fields'], 13)
        self.assertEqual(facts(res)['comparable_fields'], 13)
        self.assertEqual(facts(res)['unchanged'], 13)
        self.assertEqual(facts(res)['capture_gap_days'], 3)
        self.assertEqual(res['report']['counts']['observed'], 13)
        self.assertEqual(res['local_detail'], {})

    def test_same_day_allowed(self):
        self.assertEqual(facts(analyze(snapshot(), snapshot()))['capture_gap_days'], 0)

    def test_candidate_capture_cannot_precede_baseline(self):
        with self.assertRaisesRegex(InputError, 'Candidate capture cannot precede'):
            analyze(snapshot(), snapshot(1))

    def test_candidate_wrong_scope(self):
        a, b = snapshot(1), snapshot()
        b['domain'] = 'other.test'
        with self.assertRaises(InputError):
            analyze(a, b)

    def test_baseline_wrong_scope(self):
        a, b = snapshot(1), snapshot()
        a['domain'] = 'other.test'
        with self.assertRaises(InputError):
            analyze(a, b)

    def test_scope_canonicalization(self):
        a, b = snapshot(1), snapshot()
        b['domain'] = 'EXAMPLE.TEST.'
        self.assertEqual(facts(analyze(a, b))['unchanged'], 13)

    def test_coverage_loss_not_declared_removal(self):
        a, b = snapshot(1), snapshot()
        del b['dns']['spf']
        res = analyze(a, b)
        self.assertEqual(facts(res)['coverage_lost'], 1)
        self.assertEqual(facts(res)['changed'], 0)
        finding = check(res, 'drift-dns-spf')
        self.assertEqual(finding['level'], 'unknown')
        self.assertIn('not proof of removal', finding['rationale'])

    def test_new_empty_array_is_evidence_gain(self):
        a, b = snapshot(1), snapshot()
        del a['dns']['dkim']
        res = analyze(a, b)
        self.assertEqual(facts(res)['coverage_gained'], 1)
        self.assertEqual(facts(res)['changed'], 0)

    def test_explicit_zero_count_is_comparable(self):
        a, b = snapshot(1), snapshot()
        b['dns']['mx_count'] = 0
        res = analyze(a, b)
        self.assertEqual(facts(res)['changed'], 1)
        self.assertEqual(facts(res)['dns_changed_fields'], 1)
        self.assertEqual(check(res, 'drift-dns-mx_count')['level'], 'review')

    def test_explicit_empty_list_is_change(self):
        a, b = snapshot(1), snapshot()
        b['dns']['spf'] = []
        self.assertEqual(facts(analyze(a, b))['changed'], 1)

    def test_null_dnssec_is_unknown_but_false_comparable(self):
        a,b = snapshot(1),snapshot()
        a['dns']['dnssec_validated'] = None
        b['dns']['dnssec_validated'] = False
        self.assertEqual(facts(analyze(a, b))['coverage_gained'], 1)
        a['dns']['dnssec_validated'] = True
        self.assertEqual(facts(analyze(a, b))['changed'], 1)
        del a['dns']['dnssec_validated']
        b['dns']['dnssec_validated'] = None
        self.assertEqual(facts(analyze(a,b))['unavailable_both'], 1)

    def test_multiset_order_irrelevant(self):
        a, b = snapshot(1), snapshot()
        b['rdap']['statuses'].reverse()
        self.assertEqual(facts(analyze(a, b))['changed'], 0)

    def test_multiset_duplicate_is_change(self):
        a, b = snapshot(1), snapshot()
        b['rdap']['statuses'].append(b['rdap']['statuses'][0])
        self.assertEqual(facts(analyze(a, b))['rdap_changed_fields'], 1)

    def test_equal_count_policy_change_is_detected(self):
        a, b = snapshot(1), snapshot()
        b['dns']['spf'] = ['v=spf1 ~all']
        self.assertEqual(facts(analyze(a, b))['changed'], 1)

    def test_ipv6_and_date_syntax_canonicalization(self):
        a, b = snapshot(1), snapshot()
        b['hosting']['ip'] = '2001:0DB8:0000:0:0:0:0:1'
        b['rdap']['registered_on'] = '2020-01-01'
        self.assertEqual(facts(analyze(a,b))['changed'], 0)

    def test_aggregate_partition_and_categories(self):
        a, b = snapshot(1), snapshot()
        b['dns']['mx_count'] = 1
        b['rdap']['expires_on'] = '2036-01-01'
        b['hosting']['asn'] = 64513
        del b['dns']['dkim']
        del a['hosting']['registry']
        del a['rdap']['statuses']
        del b['rdap']['statuses']
        f = facts(analyze(a,b))
        self.assertEqual((f['changed'],f['unchanged'],f['coverage_lost'],f['coverage_gained'],f['unavailable_both']),
                         (3,7,1,1,1))
        self.assertEqual((f['dns_changed_fields'],f['rdap_changed_fields'],f['hosting_changed_fields']), (1,1,1))

    def test_redacted_raw_values_never_exported(self):
        a,b = snapshot(1),snapshot()
        a['dns']['spf'] = ['v=spf1 include:sentinel-only.invalid -all']
        b['dns']['spf'] = ['v=spf1 include:other-synthetic.invalid -all']
        a['hosting']['ip'] = '192.0.2.28'
        b['hosting']['ip'] = '192.0.2.29'
        result = json.dumps(analyze(a,b))
        for token in (SCOPE, 'sentinel-only.invalid', 'other-synthetic.invalid', '192.0.2.28',
                      '192.0.2.29', '64512', '2035-01-01', 'synthetic status'):
            self.assertNotIn(token, result)

    def test_no_outbound_network_or_filesystem_lookup(self):
        with patch('socket.create_connection', side_effect=AssertionError('unexpected socket')):
            with patch('pathlib.Path.open', side_effect=AssertionError('unexpected file')):
                self.assertEqual(facts(analyze(snapshot(1), snapshot()))['unchanged'], 13)

    def test_invalid_shape_unknown_fields_and_oversized_list(self):
        for payload in (
            {'baseline': snapshot()},
            {'baseline': snapshot(), 'candidate': snapshot(), 'extra': True},
            {'baseline': snapshot(), 'candidate': []},
            {'baseline': snapshot(), 'candidate': {**snapshot(), 'contacts': ['synthetic']}},
            {'baseline': snapshot(), 'candidate': {**snapshot(), 'dns': {'spf': ['demo'] * 21}}},
        ):
            with self.subTest(payload=type(payload)), self.assertRaises(InputError):
                analyze(snapshot(), snapshot(), payload=payload)

    def test_duplicate_json_nested_rejected(self):
        raw = '{"baseline":{"domain":"example.test","domain":"other.test"},"candidate":{}}'
        with self.assertRaisesRegex(InputError, 'duplicate keys'):
            analyze(snapshot(), snapshot(), payload=raw)

    def test_json_text_payload(self):
        payload = json.dumps({'baseline':snapshot(1), 'candidate':snapshot()})
        self.assertEqual(facts(analyze(snapshot(),snapshot(),payload=payload))['unchanged'], 13)

    def test_authorization_required(self):
        with self.assertRaises(InputError):
            analyze(snapshot(),snapshot(),authorized=False)


class SnapshotDriftLoopbackTests(unittest.TestCase):
    def test_real_local_api_only(self):
        with LocalServer(0) as server:
            t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
            try:
                conn=http.client.HTTPConnection('127.0.0.1',server.server_address[1],timeout=4)
                req={'module':'snapshot_drift','domain':SCOPE,'authorized':True,
                     'payload':{'baseline':snapshot(1),'candidate':snapshot()}}
                conn.request('POST','/api/analyze',json.dumps(req),
                             {'Host':server.host,'Origin':server.origin,'Content-Type':'application/json'})
                resp=conn.getresponse();res=json.loads(resp.read());conn.close()
                self.assertEqual(resp.status,200)
                self.assertEqual(facts(res)['unchanged'],13)
                self.assertFalse(server.live.enabled)
                self.assertNotIn(SCOPE,json.dumps(res))
            finally:
                server.shutdown();t.join()
