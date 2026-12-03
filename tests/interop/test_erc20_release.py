"""Release qualification is a one-way gate over validated calibration data."""

from copy import deepcopy
import gzip
import hashlib
import json
from pathlib import Path
import subprocess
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
        self.review_key = '302e020100300506032b657004220420' + '11' * 32
        public = self.review_crypto('return crypto.createPublicKey(key).export({format:"der",type:"spki"});', b'')
        self.write_bytes('protocol/erc20-qualification-reviewers.json', json.dumps({'test-reviewer': public}).encode())
        for name in self.release['evidence']:
            self.write_bytes(name, (checker.ROOT / name).read_bytes())
        mock = patch.object(checker, 'ROOT', self.root)
        mock.start()
        self.addCleanup(mock.stop)

    def review_crypto(self, operation, data):
        code = '''const crypto = require('node:crypto');
const key = crypto.createPrivateKey({key:Buffer.from(process.argv[1],'hex'),format:'der',type:'pkcs8'});
const result = (() => { ''' + operation + ''' })(); process.stdout.write(result.toString('hex'));'''
        return subprocess.check_output(['node', '-e', code, self.review_key], input=data).decode()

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

    def make_manifest(self, *, funding=True):
        deployment = self.release['deployment']
        bounds = self.release['qualifiedBounds']
        receipt_cap = self.release['admissionCaps']['predecessorReceiptBytes']
        ranges = []
        for entry, rows in bounds['calls']['envelopes'].items():
            run = entry in {'start', 'resume'}
            opening = {'start': 24_740, 'resume': 16_482}.get(entry, 0)
            for i, row in enumerate(rows):
                ranges.append({'minReceiptBytes': 0 if entry == 'start' else 1, 'execution': str(row['executionGas']),
                               'maxGas': str(row['submittedGas']), 'maxSignedBytes': row['signedBytes'],
                               'max': {'entry': 'run' if run else entry, 'operations': i + 1 if run else 0,
                                       'gaps': 0 if run else i + int(entry == 'advanceGaps'),
                                       'pages': 32 if run else 0, 'openingBytes': opening,
                                       'receiptBytes': 0 if entry == 'start' else receipt_cap,
                                       'calldataBytes': row['calldataBytes']}})
        return {
            'pins': {'gamma': '0x' + self.gamma.hex(), 'build': 'production', 'stateReadOnly': False,
                     'vaultRuntimeCodeHash': deployment['vaultRuntimeHash'], 'gasReserve': '500000', 'sealSpacingBlocks': 11,
                     'userGasLimit': '24000000', 'maxEncodedTxBytes': 524_288, 'returnReserveSegments': 64,
                     'deploymentBlock': int(self.fixture['activation']['blockNumber'], 16),
                     'erc20': {'fundingQualified': funding, 'factory': self.fixture['factory'],
                               'factoryRuntimeHash': '0x44c45c4feecc27a4fab03dcefea2c4297166783a2c51e87763ecc0034ae744f0',
                               'vaultInitcodeHash': self.fixture['vaultInitcodeHash'],
                               'recoveryInitcodeHash': self.fixture['recoveryInitcodeHash'],
                               'activationTx': self.fixture['activation']['transactionHash'],
                               'payoutLogs': [{'topics': 3, 'dataLength': 32}]}},
            'trust': {'bundle': 'trust-base.bundle.cbor'},
            'emitterDigest': deployment['emitterDigest'],
            'recovery': {'salt': self.fixture['generation'], 'address': deployment['recovery'],
                         'runtimeHash': deployment['recoveryRuntimeHash'], 'pins': deployment['pins'], 'ranges': ranges},
        }

    def put_b1(self, manifest):
        d = self.release['deployment']
        bounds = self.release['qualifiedBounds']
        calibration = {'ranges': manifest['recovery']['ranges'], 'ordinaryRanges': []}
        digest = '0x' + 'ac' * 32
        revision = 'ab' * 20
        specification = {
            'docs/design/nb2-continuation-v1.1.md': '0ea101251ae133ddb4b24e68b84dec7a6d0cdb725a347d996946cab403187c6b',
            'docs/design/nb2-continuation-v1.2-holder-terms.md': 'c46cd260b0e9031244efa0406f4167457f8f4cb15ab4a3bdd955003c105005af',
        }
        binding = {'genesis': d['executionGenesis'], 'gammaSha256': '0x' + hashlib.sha256(self.gamma).hexdigest(),
                   'vaultRuntime': d['vaultRuntimeHash'], 'sealSpacingBlocks': 11, 'verifierRuntime': '0x73d8b6ff84a66d57b2c0ecf92d1ea33c8afa85b8c1d69e1f5cd8ee02eaaf38b0',
                   'recoveryRuntime': d['recoveryRuntimeHash'],
                   'recoveryPins': d['pins'], 'profileSha256': '0x' + self.digest, 'calibrationSha256': '0x' + checker.canonical_sha256(calibration),
                   'blockPolicySha256': digest, 'receiptRule': digest, 'emitterDigest': d['emitterDigest'], 'token': d['token'],
                   'tokenRuntime': d['tokenRuntimeHash'], 'walletRevision': revision, 'specification': specification,
                   'receiptCodec': 'cancun-protected-4083', 'authorityCodec': 'b1-16-128-65-256-32',
                   'ingress': {'gas': 24_000_000, 'calldataBytes': 393_216, 'signedBytes': 524_288, 'peerSignedBytes': 524_288, 'frameBytes': 1_048_576}}
        manifest['bridge'] = {'sources': {'native-bridge-plugins': revision}}
        manifest['profile'] = {'specification': specification}
        manifest['admissionEnvelope'] = {
            'schema': 'unicity-nb2-admission-v2', 'qualification': 'qualified', 'binding': binding,
            'bounds': {'evidenceSha256': digest, 'assetClass': 'erc20-exact', 'ordinaryAttempts': 0,
                       'advanceBatch': bounds['calls']['advanceBatch'],
                       **{key: value for key, value in bounds['admission'].items() if key != 'maxObservedBacklog'}}}
        self.bind_bounds(manifest)

    def bind_bounds(self, manifest):
        envelope = manifest['admissionEnvelope']
        envelope['binding']['admissionBoundsSha256'] = '0x' + checker.canonical_sha256(envelope['bounds'])

    def repin_review(self, record, *, sign=True):
        if sign:
            record.pop('signature', None)
            payload = b'unicity/erc20-funding-review/v1\n' + checker.canonical_bytes(record)
            record['signature'] = self.review_crypto('return crypto.sign(null, require("node:fs").readFileSync(0), key);', payload)
        path = checker.QUALIFIED_ERC20_EVIDENCE
        self.release['evidence'][path] = self.write_bytes(path, json.dumps(record).encode())

    def publisher_bounds(self, manifest):
        self.complete()
        binding = manifest['admissionEnvelope']['binding']
        graph = manifest['deployment']
        activation = manifest['pins']['erc20']
        self.release['deployment'].update({
            'chainId': str(manifest['package']['chainId']),
            'executionGenesis': binding['genesis'], 'rootPin': graph['trustPin'], 'pins': binding['recoveryPins'],
            'vault': graph['contracts']['vault']['address'], 'vaultRuntimeHash': binding['vaultRuntime'],
            'recovery': graph['contracts']['recovery']['address'], 'recoveryRuntimeHash': binding['recoveryRuntime'],
            'token': binding['token'], 'tokenRuntimeHash': binding['tokenRuntime'],
            'factory': activation['factory'], 'factoryRuntimeHash': activation['factoryRuntimeHash'],
            'activationTx': activation['activationTx'], 'emitterDigest': binding['emitterDigest'],
            'gammaSha256': binding['gammaSha256'].removeprefix('0x'),
        })
        envelopes = self.release['qualifiedBounds']['calls']['envelopes']
        for entry in ('advanceGaps', 'redeemRecovered'):
            for row in envelopes[entry]:
                row.update(calldataBytes=30_000, signedBytes=30_220)
        policy = manifest['admissionEnvelope']['bounds']
        self.release['qualifiedBounds']['admission'] = {'maxObservedBacklog': 3, **{key: policy[key] for key in (
            'maxRunCalls', 'reserveSegments', 'settlementRetries', 'maxCalls', 'maxReplacementsPerNonce')}}

    def pin_support(self):
        bounds = self.release['qualifiedBounds']
        support = {}
        for section in bounds:
            path = f'protocol/calibration/input-{section}.json'
            raw_digest = self.write_bytes(path, json.dumps({'fixture': section}).encode())
            self.release['evidence'][path] = raw_digest
            packet = {'section': section, 'deployment': self.release['deployment'], 'semanticProfileSha256': self.digest,
                      'boundsSha256': checker.canonical_sha256(bounds[section]), 'verifiedInputs': {path: raw_digest}}
            name = f'protocol/calibration/verified-{section}.json'
            self.release['evidence'][name] = self.write_bytes(name, json.dumps(packet).encode())
            support[section] = {'path': name, 'sha256': self.release['evidence'][name]}
        return support

    def pin_qualification(self, *, manifest=None, published=False, admission=None, **overrides):
        bounds = self.release['qualifiedBounds']
        if manifest is None:
            manifest = self.make_manifest()
        support = self.pin_support()
        if not published:
            self.put_b1(manifest)
            manifest['admissionEnvelope']['bounds'].update(evidenceSha256=support['admission']['sha256'], **(admission or {}))
            self.bind_bounds(manifest)
        manifest_path = checker.QUALIFIED_ERC20_MANIFEST
        self.release['evidence'][manifest_path] = self.write_bytes(manifest_path, json.dumps(manifest).encode())
        record = {
            'deployment': self.release['deployment'],
            'semanticProfileSha256': self.digest,
            'qualifiedBoundsSha256': checker.canonical_sha256(bounds),
            'walletManifestSha256': self.release['evidence'][manifest_path],
            'supportingEvidence': support,
            'reviewer': 'test-reviewer',
            **overrides,
        }
        self.repin_review(record)
        return record

    def test_observational_profile_is_valid(self):
        self.check()

    def test_support_digest_alone_cannot_relabel_a_section(self):
        self.complete()
        record = self.pin_qualification()
        path = 'protocol/calibration/verified-calls.json'
        evidence = json.loads((self.root / path).read_bytes())
        evidence['section'] = 'admission'
        self.release['evidence'][path] = self.write_bytes(path, json.dumps(evidence).encode())
        record['supportingEvidence']['calls']['sha256'] = self.release['evidence'][path]
        self.repin_review(record, sign=False)
        with self.assertRaisesRegex(AssertionError, 'supporting evidence deployment or section mismatch'):
            self.check()

    def test_true_flag_refuses_null_and_empty_bounds(self):
        self.release['fundingQualified'] = True
        with self.assertRaisesRegex(AssertionError, 'requires all release bounds'):
            self.check()
        self.complete()
        self.release['qualifiedBounds'] = dict.fromkeys(self.release['qualifiedBounds'], {})
        with self.assertRaisesRegex(AssertionError, 'invalid ERC20 calls fields'):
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

    def test_complete_candidate_can_stay_false(self):
        self.complete()
        self.check()
        self.pin_qualification()
        self.check()
        candidate = self.make_manifest(funding=False)
        self.put_b1(candidate)
        manifest_path = checker.QUALIFIED_ERC20_MANIFEST
        self.release['evidence'][manifest_path] = self.write_bytes(manifest_path, json.dumps(candidate).encode())
        del self.release['evidence'][checker.QUALIFIED_ERC20_EVIDENCE]
        self.check()

    def test_publisher_manifest_passes_staging_and_detached_promotion(self):
        raw = Path(__file__).with_name('fixtures').joinpath('erc20-b1-publisher.json').read_bytes()
        manifest = json.loads(raw)
        for key in ('signingWindows', 'backlog'):
            self.assertNotIn(key, manifest['recovery'])
        self.assertFalse(manifest['pins']['erc20']['fundingQualified'])
        self.publisher_bounds(manifest)
        path = checker.QUALIFIED_ERC20_MANIFEST
        self.release['evidence'][path] = self.write_bytes(path, raw)
        self.check()

        manifest['pins']['erc20']['fundingQualified'] = True
        self.release['fundingQualified'] = True
        self.pin_qualification(manifest=manifest, published=True)
        self.check()

    def test_promotion_requires_a_valid_payout_log_policy_that_fits_when_sealing(self):
        self.complete()
        self.release['fundingQualified'] = True
        cases = [
            (None, r'missing pins\.erc20\.payoutLogs'),
            ([{'topics': 5, 'dataLength': 32}], 'invalid log bound'),
            ([{'topics': 3, 'dataLength': 2_000}], 'payout log policy exceeds the sealing receipt limit'),
        ]
        for logs, reason in cases:
            with self.subTest(logs=logs):
                manifest = self.make_manifest()
                activation = manifest['pins']['erc20']
                if logs is None:
                    del activation['payoutLogs']
                else:
                    activation['payoutLogs'] = logs
                self.pin_qualification(manifest=manifest)
                with self.assertRaisesRegex(AssertionError, reason):
                    self.check()

    def test_promotion_refuses_admission_bounds_that_differ_from_the_reviewed_ones(self):
        self.complete()
        self.release['fundingQualified'] = True
        for change in ({'reserveSegments': 33}, {'settlementRetries': 0}, {'maxCalls': 18}, {'maxReplacementsPerNonce': 5}):
            with self.subTest(change=change):
                self.pin_qualification(admission=change)
                with self.assertRaisesRegex(AssertionError, 'admission envelope mismatch|release call bound'):
                    self.check()
        for change, reason in (({'ordinaryAttempts': 1}, 'invalid B1 admission bounds'), ({'advanceBatch': 2}, 'invalid B1 admission bounds'),
                               ({'assetClass': 'native-eoa'}, 'unsupported ERC20 B1 recovery class')):
            with self.subTest(change=change):
                self.pin_qualification(admission=change)
                with self.assertRaisesRegex(AssertionError, reason):
                    self.check()

    def test_promotion_requires_the_whole_route_at_the_reviewed_backlog(self):
        self.complete()
        self.release['fundingQualified'] = True
        admission = self.release['qualifiedBounds']['admission']
        admission['maxObservedBacklog'] = 4
        self.pin_qualification()
        with self.assertRaisesRegex(AssertionError, 'recovery exceeds the release call bound'):
            self.check()
        admission['maxCalls'] += 1
        self.pin_qualification()
        self.check()

    def test_releases_from_before_the_payer_budget_cannot_be_promoted(self):
        self.complete()
        self.release['fundingQualified'] = True
        manifest = self.make_manifest()
        self.put_b1(manifest)
        envelope = manifest.pop('admissionEnvelope')
        manifest['feeEnvelope'] = {**envelope, 'schema': 'unicity-nb2-fee-v1'}
        manifest['peakWindowEnvelope'] = {**envelope, 'schema': 'unicity-nb2-peak-v1'}
        self.pin_qualification(manifest=manifest, published=True)
        with self.assertRaisesRegex(AssertionError, 'must bind the same holder terms'):
            self.check()
        earlier = {'docs/design/nb2-continuation-v1.1.md': '0ea101251ae133ddb4b24e68b84dec7a6d0cdb725a347d996946cab403187c6b',
                   'docs/design/nb2-continuation-v1.1-holder-commitment.md': '67a60baf36aef059991ce2dea86a9d7054b2c90472efe84f69f2165712833504'}
        for bound in (manifest['profile'], manifest['feeEnvelope']['binding'], manifest['peakWindowEnvelope']['binding']):
            bound['specification'] = earlier
        self.pin_qualification(manifest=manifest, published=True)
        with self.assertRaisesRegex(AssertionError, 'missing B1 admission envelope|qualified recovery release is required'):
            self.check()

    def test_wallet_funding_flag_requires_independent_review_even_when_outer_flag_is_false(self):
        self.complete()
        manifest = self.make_manifest()
        self.put_b1(manifest)
        manifest_path = checker.QUALIFIED_ERC20_MANIFEST
        self.release['evidence'][manifest_path] = self.write_bytes(manifest_path, json.dumps(manifest).encode())
        with self.assertRaisesRegex(AssertionError, 'missing deployment-specific'):
            self.check()
        record = self.pin_qualification(manifest=manifest)
        self.check()
        record['signature'] = '12' * 64
        self.repin_review(record, sign=False)
        with self.assertRaisesRegex(AssertionError, 'invalid independent ERC20 qualification review signature'):
            self.check()
        record = self.pin_qualification(manifest=manifest)
        manifest['status'] = 'changed-after-review'
        pin = self.write_bytes(manifest_path, json.dumps(manifest).encode())
        self.release['evidence'][manifest_path] = pin
        record['walletManifestSha256'] = pin
        self.repin_review(record, sign=False)
        with self.assertRaisesRegex(AssertionError, 'invalid independent ERC20 qualification review signature'):
            self.check()
        self.pin_qualification(manifest=manifest, reviewer='candidate-key')
        with self.assertRaisesRegex(AssertionError, 'unknown independent ERC20 qualification reviewer'):
            self.check()

    def test_promotion_requires_complete_run_schedule_within_max_calls(self):
        self.complete()
        self.release['qualifiedBounds']['admission']['maxRunCalls'] = 1
        self.pin_qualification()
        with self.assertRaisesRegex(AssertionError, 'no complete Run schedule'):
            self.check()

    def test_promotion_quotes_each_advance_and_every_terminal_suffix(self):
        self.complete()
        envelopes = self.release['qualifiedBounds']['calls']['envelopes']
        for entry in ['advanceGaps', 'redeemRecovered']:
            for suffix, row in enumerate(envelopes[entry]):
                with self.subTest(entry=entry, suffix=suffix):
                    saved = row.copy()
                    row.update(calldataBytes=26_627, signedBytes=26_827)
                    self.pin_qualification()
                    with self.assertRaisesRegex(AssertionError, f'cannot quote {entry} {suffix + (entry == "advanceGaps")}'):
                        self.check()
                    row.update(saved)

    def test_promotion_refuses_an_ordinary_route(self):
        self.complete()
        manifest = self.make_manifest()
        manifest['recovery']['ordinaryRanges'] = [{'maxEvidenceBytes': 100_000, 'maxOperations': 16, 'maxGaps': '70', 'execution': '900001',
                                                   'maxGas': '24000000', 'maxSignedBytes': 524_288}]
        self.pin_qualification(manifest=manifest)
        with self.assertRaisesRegex(AssertionError, 'ERC20 returns use the recovered route only'):
            self.check()

    def test_promotion_requires_the_exact_wallet_manifest(self):
        self.complete()
        self.release['fundingQualified'] = True
        self.pin_qualification(manifest=self.make_manifest(funding=False))
        with self.assertRaisesRegex(AssertionError, 'must enable funding'):
            self.check()
        self.pin_qualification()
        manifest = checker.QUALIFIED_ERC20_MANIFEST
        del self.release['evidence'][manifest]
        with self.assertRaisesRegex(AssertionError, 'qualified ERC20 wallet manifest pin'):
            self.check()
        self.pin_qualification()
        self.write_bytes(manifest, (self.root / manifest).read_bytes() + b'\n')
        with self.assertRaisesRegex(AssertionError, 'evidence digest mismatch'):
            self.check()

    def test_true_flag_requires_deployment_specific_evidence(self):
        self.complete()
        self.release['fundingQualified'] = True
        with self.assertRaisesRegex(AssertionError, 'missing deployment-specific'):
            self.check()
        self.pin_qualification(deployment={**self.release['deployment'], 'chainId': '1'})
        with self.assertRaisesRegex(AssertionError, 'deployment mismatch'):
            self.check()
        self.pin_qualification(qualifiedBoundsSha256='01' * 32)
        with self.assertRaisesRegex(AssertionError, 'bounds mismatch'):
            self.check()
        self.pin_qualification()
        self.check()

    def test_promotion_refuses_malformed_manifest_and_mismatched_recovery(self):
        self.complete()
        self.release['fundingQualified'] = True
        cases = [
            ('recovery', 'pins', '0x' + '01' * 32, 'recovery pins differ from gamma'),
            ('recovery', 'runtimeHash', '0x' + '01' * 32, 'recoveryRuntimeHash mismatch'),
            ('recovery', 'ranges', [], 'indivisible Run operation'),
            ('pins', 'gamma', '0x1234', 'ConfigShape'),
        ]
        for section, field, value, reason in cases:
            with self.subTest(field=field):
                manifest = self.make_manifest()
                manifest[section][field] = value
                self.pin_qualification(manifest=manifest)
                with self.assertRaisesRegex(AssertionError, reason):
                    self.check()
        manifest = self.make_manifest()
        resume = next(r for r in manifest['recovery']['ranges']
                      if r['max']['entry'] == 'run' and r['minReceiptBytes'] == 1)
        resume['max']['receiptBytes'] -= 1
        self.pin_qualification(manifest=manifest)
        with self.assertRaisesRegex(AssertionError, 'indivisible Run operation'):
            self.check()

    def test_promotion_refuses_a_mismatched_gamma_digest(self):
        self.complete()
        self.release['fundingQualified'] = True
        self.release['deployment']['gammaSha256'] = '01' * 32
        self.pin_qualification()
        with self.assertRaisesRegex(AssertionError, 'gammaSha256 mismatch'):
            self.check()

    def test_promotion_refuses_unquotable_run_shapes(self):
        self.complete()
        self.release['fundingQualified'] = True
        cases = [
            (0, 'openingBytes', 18_000, 'cannot quote Start'),
            (1, 'openingBytes', 16_481, 'cannot quote Resume'),
            (1, 'pages', 11, 'cannot quote the terminal Resume'),
        ]
        for minimum, field, value, reason in cases:
            with self.subTest(field=field, minimum=minimum):
                manifest = self.make_manifest()
                run = next(r for r in manifest['recovery']['ranges']
                           if r['max']['entry'] == 'run' and r['minReceiptBytes'] == minimum)
                run['max'][field] = value
                self.pin_qualification(manifest=manifest)
                with self.assertRaisesRegex(AssertionError, reason):
                    self.check()

        self.release['qualifiedBounds']['calls']['envelopes']['start'][0].update(
            calldataBytes=32_000, signedBytes=32_220)
        self.pin_qualification()
        with self.assertRaisesRegex(AssertionError, 'cannot quote Start'):
            self.check()

    def test_promotion_refuses_test_only_or_nonstandard_pins(self):
        self.complete()
        self.release['fundingQualified'] = True
        for field, value in [('stateReadOnly', True), ('maxEncodedTxBytes', 400_000)]:
            with self.subTest(pin=field):
                manifest = self.make_manifest()
                manifest['pins'][field] = value
                self.pin_qualification(manifest=manifest)
                with self.assertRaisesRegex(AssertionError, field):
                    self.check()

    def test_invalid_values_cannot_be_qualified(self):
        self.complete()
        self.release['fundingQualified'] = True
        cases = [
            ('calls', 'advanceBatch', True, 'advance batch'),
            ('admission', 'reserveSegments', 0, 'reserveSegments'),
            ('admission', 'settlementRetries', -1, 'settlementRetries'),
            ('admission', 'maxCalls', 16, 'release call bound'),
        ]
        for section, key, value, reason in cases:
            with self.subTest(section=section, key=key):
                bound = self.release['qualifiedBounds'][section]
                original = bound[key]
                bound[key] = value
                self.pin_qualification()
                with self.assertRaisesRegex(AssertionError, reason):
                    self.check()
                bound[key] = original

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
