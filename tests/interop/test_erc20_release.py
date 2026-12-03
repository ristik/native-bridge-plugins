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
                    'start': 1, 'resume': 1, 'advanceGaps': 3, 'redeemRecovered': 3, 'ordinary': 0,
                }.items()},
            },
            'arrivals': {
                'maxObservedBacklog': 3, 'peakSeals': 2, 'elapsedMs': 30_000,
                'receiptP99Ms': 5_000, 'advanceWindowMs': 8_000, 'finalInclusionMs': 9_000, 'qualifiedForMs': 300_000,
                'sealCurve': {'burst': 0, 'periodMs': 10_000, 'perPeriod': 1},
            },
            'inclusionAndFunding': {
                'maxRunCalls': 4, 'maxNonce': 255, 'startingNonce': 0, 'feeWindowMs': 500_000,
                'progressWindowMs': 30_000, 'ordinaryAttempts': 0, 'ordinaryInclusionMs': 0,
                'maximumFeePerGas': str(checker.D2_BASE_FEE_CEILING + 500_000), 'priorityFeePerGas': '500000',
                'maximumPriorityFeePerGas': '500000', 'maxReplacementsPerNonce': 0,
                'freeBalance': str(10**30), 'authorizedBudget': str(10**30),
                'feeHorizon': {'executionCommit': checker.B1_FEE_EXECUTION, 'referenceBlock': 21, 'throughBlock': 1_600,
                               'referenceBlockHash': '0x' + 'eb' * 32, 'referenceBaseFeePerGas': '1000000',
                               'ordinaryGasCapacity': 60_000_000, 'blocks': 1_579, 'minimumTipPerGas': '500000',
                               'maximumLiveFeePerGas': '0', 'maximumLiveTipPerGas': '0', 'maximumLiveGasLimit': 0,
                               'baseFeeRule': 'd2-deployment-bound', 'baseFeeCeilingWei': str(checker.D2_BASE_FEE_CEILING),
                               'd2': [{'throughBlock': 1_600, 'maxOrdinaryGas': 30_000_000,
                                       'floorWei': str(checker.D2_BASE_FEE_CEILING), 'denominator': 8}]},
            },
        }

    def make_manifest(self, *, funding=True, reserve=500_000):
        deployment = self.release['deployment']
        bounds = self.release['qualifiedBounds']
        receipt_cap = self.release['admissionCaps']['predecessorReceiptBytes']
        ranges = []
        for entry, rows in bounds['calls']['envelopes'].items():
            if entry == 'ordinary':
                continue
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
                     'vaultRuntimeCodeHash': deployment['vaultRuntimeHash'], 'gasReserve': str(reserve),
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
                         'runtimeHash': deployment['recoveryRuntimeHash'], 'pins': deployment['pins'], 'ranges': ranges,
                         'backlog': {'duringProgress': '3', 'receiptP99Ms': '5000', 'advancePeakSeals': '1',
                                     'finalInclusionMs': '9000', 'finalPeakSeals': '1', 'qualifiedForMs': '300000'}},
        }

    def put_b1(self, manifest):
        d = self.release['deployment']
        bounds = self.release['qualifiedBounds']
        timing = bounds['inclusionAndFunding']
        for ranges in manifest['recovery'].get('ordinaryRanges', []):
            ranges.setdefault('maxGas', '24000000')
            ranges.setdefault('maxSignedBytes', 524_288)
        calibration = {'ranges': manifest['recovery']['ranges'], 'ordinaryRanges': manifest['recovery'].get('ordinaryRanges', [])}
        digest = '0x' + 'ac' * 32
        revision = 'ab' * 20
        specification = {
            'docs/design/nb2-continuation-v1.1.md': '0ea101251ae133ddb4b24e68b84dec7a6d0cdb725a347d996946cab403187c6b',
            'docs/design/nb2-continuation-v1.1-holder-commitment.md': '67a60baf36aef059991ce2dea86a9d7054b2c90472efe84f69f2165712833504',
        }
        binding = {'genesis': d['executionGenesis'], 'gammaSha256': '0x' + hashlib.sha256(self.gamma).hexdigest(),
                   'vaultRuntime': d['vaultRuntimeHash'], 'verifierRuntime': '0x73d8b6ff84a66d57b2c0ecf92d1ea33c8afa85b8c1d69e1f5cd8ee02eaaf38b0',
                   'recoveryRuntime': d['recoveryRuntimeHash'],
                   'recoveryPins': d['pins'], 'profileSha256': '0x' + self.digest, 'calibrationSha256': '0x' + checker.canonical_sha256(calibration),
                   'blockPolicySha256': digest, 'receiptRule': digest, 'emitterDigest': d['emitterDigest'], 'token': d['token'],
                   'tokenRuntime': d['tokenRuntimeHash'], 'walletRevision': revision, 'specification': specification,
                   'receiptCodec': 'cancun-protected-4083', 'authorityCodec': 'b1-16-128-65-256-32',
                   'ingress': {'gas': 24_000_000, 'calldataBytes': 393_216, 'signedBytes': 524_288, 'peerSignedBytes': 524_288, 'frameBytes': 1_048_576}}
        manifest['bridge'] = {'sources': {'native-bridge-plugins': revision}}
        manifest['profile'] = {'specification': specification}
        manifest['feeEnvelope'] = {'schema': 'unicity-nb2-fee-v1', 'qualification': 'qualified', 'binding': binding,
                                   'bounds': {**checker.fee_policy(timing), 'evidenceSha256': digest, 'maxCalls': 100, 'maxBlocks': 1579,
                                              'maxBlocksInWindow': {'burst': 0, 'periodMs': 300, 'perPeriod': 1}}}
        manifest['peakWindowEnvelope'] = {'schema': 'unicity-nb2-peak-v1', 'qualification': 'qualified', 'binding': binding,
                                          'bounds': {'evidenceSha256': digest, 'holderWindowMs': 10, 'observationAgeMs': 2000, 'serviceHorizonMs': 300_000,
                                                     'arrivals': bounds['arrivals']['sealCurve'].copy(), 'restoreMs': 0,
                                                     'burnMs': 1, 'importMs': 0, 'ordinaryMs': timing['ordinaryInclusionMs'],
                                                     'runMs': 1, 'advanceMs': 8000, 'finalMs': 9000, 'refreshMs': 0,
                                                     'maxRunCalls': timing['maxRunCalls'], 'advanceBatch': 3}}
        self.bind_bounds(manifest)

    def bind_bounds(self, manifest):
        fee, peak = manifest['feeEnvelope'], manifest['peakWindowEnvelope']
        digest = '0x' + checker.canonical_sha256({'fee': fee['bounds'], 'peak': peak['bounds']})
        for envelope in (fee, peak):
            envelope['binding']['admissionBoundsSha256'] = digest

    def repin_review(self, record, *, sign=True):
        if sign:
            record.pop('signature', None)
            payload = b'unicity/erc20-funding-review/v1\n' + checker.canonical_bytes(record)
            record['signature'] = self.review_crypto('return crypto.sign(null, require("node:fs").readFileSync(0), key);', payload)
        path = checker.QUALIFIED_ERC20_EVIDENCE
        self.release['evidence'][path] = self.write_bytes(path, json.dumps(record).encode())

    def publisher_bounds(self, manifest):
        self.complete()
        binding = manifest['feeEnvelope']['binding']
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

    def pin_qualification(self, *, manifest=None, published=False, peak_overrides=None, **overrides):
        bounds = self.release['qualifiedBounds']
        if manifest is None:
            manifest = self.make_manifest()
        support = self.pin_support()
        if not published:
            self.put_b1(manifest)
            manifest['feeEnvelope']['bounds']['evidenceSha256'] = support['inclusionAndFunding']['sha256']
            manifest['peakWindowEnvelope']['bounds']['evidenceSha256'] = support['arrivals']['sha256']
        if peak_overrides:
            manifest['peakWindowEnvelope']['bounds'].update(peak_overrides)
        if not published:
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

    def test_fee_horizon_requires_the_full_block_span_and_tip(self):
        self.complete()
        fee = self.release['qualifiedBounds']['inclusionAndFunding']
        fee['feeHorizon']['blocks'] = 2
        fee['feeHorizon']['throughBlock'] = 23
        with self.assertRaisesRegex(AssertionError, 'fee horizon blocks'):
            self.check()
        fee['feeHorizon']['blocks'] = 1_579
        fee['feeHorizon']['throughBlock'] = 1_600
        fee['maximumFeePerGas'] = str(checker.D2_BASE_FEE_CEILING + 499_999)
        with self.assertRaisesRegex(AssertionError, 'cannot cover the full block horizon'):
            self.check()
        fee['maximumFeePerGas'] = str(checker.D2_BASE_FEE_CEILING + 500_000)
        self.check()
        fee['feeHorizon']['ordinaryGasCapacity'] += 1
        with self.assertRaisesRegex(AssertionError, 'capacity must be divisible by the elasticity'):
            self.check()

    def test_replaces_at_highest_live_fee_and_gas_exposure(self):
        self.complete()
        fee = self.release['qualifiedBounds']['inclusionAndFunding']
        prior = checker.D2_BASE_FEE_CEILING + 500_001
        fee['feeHorizon'].update(maximumLiveFeePerGas=str(prior), maximumLiveTipPerGas='500002', maximumLiveGasLimit=24_000_000)
        fee.update(maxReplacementsPerNonce=1, maximumFeePerGas=str(prior))
        with self.assertRaisesRegex(AssertionError, 'replacement fee cap differs'):
            self.check()
        fee['maximumFeePerGas'] = str(prior + prior // 10 + 1)
        fee['maximumPriorityFeePerGas'] = str(500002 + 500002 // 10 + 1)
        fee['authorizedBudget'] = str(10**14)
        with self.assertRaisesRegex(AssertionError, 'insufficient ERC20 funded reserve'):
            self.check()
        fee['authorizedBudget'] = str(10**30)
        self.check()

    def test_deployment_bound_funding_uses_the_scheduled_floor_and_shared_bid(self):
        self.complete()
        sample = json.loads((Path(__file__).resolve().parents[1] / 'nb2-journal/d2-deployment-bound.json').read_text())
        funding = self.release['qualifiedBounds']['inclusionAndFunding']
        fee = funding['feeHorizon']
        fee.update(baseFeeRule='d2-deployment-bound', baseFeeCeilingWei=sample['baseFeeCeilingWei'],
                   minimumTipPerGas=sample['inclusionTipWei'], ordinaryGasCapacity=sample['ordinaryGasCapacity'],
                   referenceBaseFeePerGas=sample['referenceBaseFeeWei'])
        fee['d2'] = [{'throughBlock': fee['throughBlock'], 'maxOrdinaryGas': sample['ordinaryGasCapacity'] // 2,
                      'floorWei': sample['baseFeeCeilingWei'], 'denominator': sample['denominator']}]
        funding.update(maximumFeePerGas=sample['replacementFeeCapWei'], maximumPriorityFeePerGas=sample['replacementTipWei'],
                       priorityFeePerGas=sample['inclusionTipWei'], maxReplacementsPerNonce=sample['maxReplacementsPerNonce'])
        self.check()
        fee['d2'][0]['floorWei'] = '2000001'
        with self.assertRaisesRegex(AssertionError, 'D2 fee policy exceeds the qualified ceiling'):
            self.check()
        for rule in (None, 'd2-protocol-maximum'):
            fee['baseFeeRule'] = rule
            with self.assertRaisesRegex(AssertionError, 'predates deployment-bound fees'):
                self.check()

    def test_qualification_rejects_live_bid_that_the_shared_signer_cannot_include(self):
        self.complete()
        fee = self.release['qualifiedBounds']['inclusionAndFunding']
        prior = 10**19
        fee['feeHorizon'].update(maximumLiveFeePerGas=str(prior), maximumLiveTipPerGas=str(prior), maximumLiveGasLimit=24_000_000)
        bumped = prior + prior // 10 + 1
        fee.update(maxReplacementsPerNonce=1, maximumFeePerGas=str(bumped + checker.D2_BASE_FEE_CEILING), maximumPriorityFeePerGas=str(bumped))
        with self.assertRaisesRegex(AssertionError, 'B1 bid is outside the authorized limits or cannot cover inclusion'):
            self.check()

    def test_support_digest_alone_cannot_relabel_a_section(self):
        self.complete()
        record = self.pin_qualification()
        path = 'protocol/calibration/verified-calls.json'
        evidence = json.loads((self.root / path).read_bytes())
        evidence['section'] = 'arrivals'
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
        del self.release['qualifiedBounds']['arrivals']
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
        self.assertNotIn('signingWindows', manifest['recovery'])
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

    def test_promotion_refuses_a_tighter_seal_curve_at_the_same_advance_window(self):
        self.complete()
        self.release['fundingQualified'] = True
        # Both plans use 8,000 ms for an Advance. The wallet curve would allow
        # zero new seals per Advance while the reviewed curve allows one.
        self.pin_qualification(peak_overrides={'arrivals': {'burst': 0, 'periodMs': 8_000, 'perPeriod': 0}})
        with self.assertRaisesRegex(AssertionError, 'seal arrival curve differs from the verified curve'):
            self.check()

    def test_promotion_funds_only_the_supported_shorter_progress_window(self):
        self.complete()
        funding = self.release['qualifiedBounds']['inclusionAndFunding']
        funding['maxNonce'] = 38  # Four Runs, 34 Advances and settlement.
        with self.assertRaisesRegex(AssertionError, 'nonce reserve'):
            self.check()  # The full 30,000 ms review window needs 35 Advances.

        self.release['fundingQualified'] = True
        bid = int(funding['maximumFeePerGas'])
        short_reserve = (4 * 5_000_000 + (34 + 1) * 3_500_000) * bid
        funding['authorizedBudget'] = str(short_reserve)
        self.pin_qualification()
        self.check()  # The wallet's 5 ms progress window needs only 34.
        funding['authorizedBudget'] = str(short_reserve - 1)
        self.pin_qualification()
        with self.assertRaisesRegex(AssertionError, 'funded reserve'):
            self.check()
        funding['authorizedBudget'] = str(short_reserve + 3_500_000 * bid)

        # Both curves cover one seal per 8,000 ms Advance. Over the wallet's
        # 10,005 ms progress window, the verified curve allows two seals.
        self.pin_qualification(peak_overrides={'restoreMs': 10_000,
                                               'arrivals': {'burst': 0, 'periodMs': 20_000, 'perPeriod': 1}})
        with self.assertRaisesRegex(AssertionError, 'seal arrival curve differs from the verified curve'):
            self.check()
        self.pin_qualification(peak_overrides={'restoreMs': 10_000})
        with self.assertRaisesRegex(AssertionError, 'nonce reserve'):
            self.check()  # That shorter window still needs the 35th Advance.
        funding['maxNonce'] = 39
        self.pin_qualification(peak_overrides={'restoreMs': 10_000})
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
        self.release['qualifiedBounds']['inclusionAndFunding']['maxRunCalls'] = 1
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

    def test_ordinary_covering_backlog_requires_two_operations_in_the_same_range(self):
        self.complete()
        manifest = self.enable_ordinary()
        covering = manifest['recovery']['ordinaryRanges'][0]
        covering['maxOperations'] = 1
        manifest['recovery']['ordinaryRanges'].append({**covering, 'maxOperations': 16, 'maxGaps': '66'})
        self.pin_qualification(manifest=manifest)
        with self.assertRaisesRegex(AssertionError, 'cannot cover preflight history'):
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

    def test_promotion_refuses_mismatched_windows_and_gamma_digest(self):
        self.complete()
        self.release['fundingQualified'] = True
        self.pin_qualification()
        arrivals = self.release['qualifiedBounds']['arrivals']
        arrivals['advanceWindowMs'] = 7_900
        with self.assertRaisesRegex(AssertionError, 'advanceWindowMs mismatch'):
            self.check()
        arrivals['advanceWindowMs'] = 8_000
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

    def enable_ordinary(self, *, reserve=500_000, gaps=70, execution=900_001):
        bounds = self.release['qualifiedBounds']
        bounds['inclusionAndFunding'].update(ordinaryAttempts=1, ordinaryInclusionMs=9_000)
        evidence = 100_000
        history = 32 + 257 * gaps
        calldata = 196 + evidence + 32 * ((history + 31) // 32)
        minimum = 21_000 + 16 * calldata + (6 * execution + 4) // 5 + max(500_000, reserve)
        row = {'calldataBytes': calldata, 'signedBytes': calldata + 200, 'executionGas': execution, 'submittedGas': minimum}
        bounds['calls']['envelopes']['ordinary'][:] = [row.copy() for _ in range(3)]
        manifest = self.make_manifest(reserve=reserve)
        manifest['recovery']['ordinaryRanges'] = [
            {'maxEvidenceBytes': evidence, 'maxOperations': 16, 'maxGaps': str(gaps), 'execution': str(execution)},
        ]
        return manifest

    def test_minimum_ordinary_gas_uses_the_manifest_reserve_with_a_floor(self):
        self.complete()
        self.release['fundingQualified'] = True
        ordinary = self.release['qualifiedBounds']['calls']['envelopes']['ordinary']
        for reserve in [250_000, 700_000]:
            with self.subTest(reserve=reserve):
                manifest = self.enable_ordinary(reserve=reserve)
                self.pin_qualification(manifest=manifest)
                self.check()
                ordinary[1]['submittedGas'] -= 1
                self.pin_qualification(manifest=manifest)
                with self.assertRaisesRegex(AssertionError, 'ordinary submitted gas'):
                    self.check()

    def test_ordinary_requires_full_preflight_history(self):
        self.complete()
        self.release['fundingQualified'] = True
        self.pin_qualification(manifest=self.enable_ordinary(gaps=2))
        with self.assertRaisesRegex(AssertionError, 'cannot cover preflight history'):
            self.check()

    def test_each_ordinary_suffix_covers_every_declared_range(self):
        self.complete()
        self.release['fundingQualified'] = True
        manifest = self.enable_ordinary()
        manifest['recovery']['ordinaryRanges'].append(
            {'maxEvidenceBytes': 80_000, 'maxOperations': 20, 'maxGaps': '72', 'execution': '950001'})
        rows = self.release['qualifiedBounds']['calls']['envelopes']['ordinary']
        for row in rows:
            row['executionGas'] += 50_000
            row['submittedGas'] += 60_000
        for suffix, row in enumerate(rows):
            with self.subTest(suffix=suffix):
                row['calldataBytes'] -= 1
                self.pin_qualification(manifest=manifest)
                with self.assertRaisesRegex(AssertionError, f'exceeds reviewed envelope for suffix {suffix}'):
                    self.check()
                row['calldataBytes'] += 1
        rows[1]['executionGas'] -= 1
        self.pin_qualification(manifest=manifest)
        with self.assertRaisesRegex(AssertionError, 'exceeds reviewed envelope for suffix 1'):
            self.check()
        rows[1]['executionGas'] += 1
        self.pin_qualification(manifest=manifest)
        self.check()

    def test_invalid_values_cannot_be_qualified(self):
        self.complete()
        self.release['fundingQualified'] = True
        cases = [
            ('calls', 'advanceBatch', True, 'advance batch'),
            ('inclusionAndFunding', 'authorizedBudget', '1', 'funded reserve'),
            ('inclusionAndFunding', 'maxNonce', 1, 'nonce reserve'),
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

    def test_provisional_bounds_require_catch_up_and_a_payable_final_window(self):
        self.complete()
        arrivals = self.release['qualifiedBounds']['arrivals']
        arrivals['sealCurve']['periodMs'] = 8_000
        with self.assertRaisesRegex(AssertionError, 'exceeds one seal'):
            self.check()
        arrivals['sealCurve']['periodMs'] = 2_000
        arrivals['finalInclusionMs'] = 1_000
        with self.assertRaisesRegex(AssertionError, 'catch-up bound'):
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
