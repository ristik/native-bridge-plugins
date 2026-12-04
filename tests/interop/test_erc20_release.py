"""Validate the preserved ERC20 deployment measurements."""

from copy import deepcopy
import gzip
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tools import check_protocol as checker


RELEASE = 'protocol/release-erc20-calibration.json'
DEPLOYMENT_FIXTURE = 'protocol/vectors/erc20-nb2/sdk-deployment.json.gz'


class Erc20ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.profile = checker.load('protocol/profile-erc20.json')
        self.release = checker.load(RELEASE)
        self.digest = self.release['semanticProfileSha256']
        self.fixture = json.loads(gzip.decompress((checker.ROOT / DEPLOYMENT_FIXTURE).read_bytes()))
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for name in self.release['evidence']:
            self.write_bytes(name, (checker.ROOT / name).read_bytes())
        mock = patch.object(checker, 'ROOT', self.root)
        mock.start()
        self.addCleanup(mock.stop)

    def write_bytes(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return hashlib.sha256(data).hexdigest()

    def check(self):
        self.write_bytes(RELEASE, json.dumps(self.release).encode())
        checker.check_erc20_release(self.digest, self.profile)

    def complete(self):
        asset = self.fixture['assets'][1]
        config = bytes.fromhex(asset['config'][2:])
        length = int.from_bytes(config[32:64], 'big')
        self.gamma = config[64:64 + length]
        log = self.fixture['activation']['logs'][1]['data'][2:]
        self.release['deployment'] = {
            'chainId': '31337',
            **{name: asset[name] for name in ('vault', 'recovery', 'token')},
            'executionGenesis': self.fixture['genesis']['hash'],
            'rootPin': '0x8d0759c87fd19a9677e12e605655dd90d8ce1ae78d713c032fd693c53df93366',
            'pins': '0x396fe025656869b30d83929df20dddc5dc848b2f23a1620a19c985ea45ce9687',
            'vaultRuntimeHash': '0x' + log[64:128],
            'recoveryRuntimeHash': '0x' + log[128:192],
            'tokenRuntimeHash': '0x' + 'ab' * 32,
            'factory': self.fixture['factory'],
            'factoryRuntimeHash': '0x44c45c4feecc27a4fab03dcefea2c4297166783a2c51e87763ecc0034ae744f0',
            'activationTx': self.fixture['activation']['transactionHash'],
            'emitterDigest': '0x' + 'ad' * 32,
            'gammaSha256': hashlib.sha256(self.gamma).hexdigest(),
            'authorityProfileSha256': 'cd' * 32,
        }
        call = {'calldataBytes': 100_000, 'signedBytes': 100_220, 'executionGas': 900_000, 'submittedGas': 3_500_000}
        run = {**call, 'calldataBytes': 230_000, 'signedBytes': 230_220, 'submittedGas': 5_000_000}
        self.release['qualifiedBounds'] = {
            'calls': {
                'maxStartOperations': 1, 'maxResumeOperations': 1, 'advanceBatch': 3,
                'envelopes': {name: [deepcopy(run if name in {'start', 'resume'} else call) for _ in range(count)] for name, count in {
                    'start': 1, 'resume': 1, 'advanceGaps': 3, 'redeemRecovered': 3,
                }.items()},
            },
            # Four Runs, 11 Advances for 35 seals, the settlement and its retry.
            'admission': {'maxRunCalls': 4, 'reserveSegments': 32, 'settlementRetries': 1, 'maxCalls': 17,
                          'maxReplacementsPerNonce': 4, 'maxObservedBacklog': 3},
        }

    def test_observational_profile_is_valid(self):
        self.check()

    def test_legacy_release_cannot_enable_funding(self):
        for value in (True, 'false', None):
            with self.subTest(value=value):
                self.release['fundingQualified'] = value
                with self.assertRaisesRegex(AssertionError, 'cannot enable funding'):
                    self.check()

    def test_detached_release_is_refused(self):
        self.release['evidence']['protocol/calibration/erc20-qualified-release.json'] = '0' * 64
        with self.assertRaisesRegex(AssertionError, 'per-token ERC20 releases have been retired'):
            self.check()

    def test_missing_section_is_refused(self):
        del self.release['qualifiedBounds']['admission']
        with self.assertRaisesRegex(AssertionError, 'invalid ERC20 qualifiedBounds fields'):
            self.check()

    def test_either_missing_or_changed_evidence_pin_is_refused(self):
        original = self.release['evidence'].copy()
        for name, expected in original.items():
            with self.subTest(name=name):
                del self.release['evidence'][name]
                with self.assertRaisesRegex(AssertionError, 'missing required ERC20 evidence pin'):
                    self.check()
                self.release['evidence'][name] = expected
                path = self.root / name
                raw = path.read_bytes()
                path.write_bytes(raw + b' ')
                with self.assertRaisesRegex(AssertionError, 'calibration evidence digest mismatch'):
                    self.check()
                path.write_bytes(raw)

    def test_measured_candidate_is_valid(self):
        self.complete()
        self.check()

    def test_every_suffix_and_signed_envelope_are_required(self):
        self.complete()
        envelopes = self.release['qualifiedBounds']['calls']['envelopes']
        missing = envelopes['redeemRecovered'].pop()
        with self.assertRaisesRegex(AssertionError, 'incomplete ERC20 redeemRecovered'):
            self.check()
        envelopes['redeemRecovered'].append(missing)
        missing['signedBytes'] = missing['calldataBytes']
        with self.assertRaisesRegex(AssertionError, 'redeemRecovered signed bytes'):
            self.check()
