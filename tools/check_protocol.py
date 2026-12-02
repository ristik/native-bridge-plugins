#!/usr/bin/env python3
"""Native bridge v2 profile/ABI digest checks and exact dependency pin checks."""
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tomllib


ROOT = Path(__file__).resolve().parents[1]
# the installed SDKs, the ones protocol/interop.md pins: the ristik lines (integration/enshrined-evm)
SDK_JS_FORK_COMMIT = 'c5840ef5f59201c52ea6cf7034ee02cb48d54007'
SDK_JS_FORK_VERSION = '4.0.0-utb.c5840ef'
SDK_RUST_FORK_COMMIT = 'de79e6c1e393a1846b75bca0640b9ec9a55aa143'
REQUIRED_ERC20_EVIDENCE = {
    'protocol/calibration/erc20-1349-native.json',
    'protocol/calibration/erc20-1349-live.json',
}
QUALIFIED_ERC20_EVIDENCE = 'protocol/calibration/erc20-qualified-release.json'
QUALIFIED_ERC20_MANIFEST = 'protocol/calibration/erc20-qualified-wallet-manifest.json'
B1_PREDECESSOR_RECEIPT_BYTES = 26_489


def load(path):
    return json.loads((ROOT / path).read_text())


def check_v2_profile():
    """Native bridge v2 (protocol 10, bft-core#1097): the profile binds its normative artifacts by digest."""
    profile = load('protocol/profile.json')
    assert profile['nativeBridgeProtocolVersion'] == 10 and profile['identityFamily'] == 'unicity-native-nb2-11'
    assert profile['tags']['receiptBacking'] == 39051 and profile['tags']['segmentReturn'] == 39052
    assert profile['versions']['depositProof'] == 1 and profile['versions']['depositProofArity'] == 6
    assert profile['versions']['config'] == profile['versions']['splitJustification'] == 2
    assert profile['flatEvidence']['wireVersion'] == 0x0101
    assert profile['flatEvidence']['magic'] == 'NB2L'
    assert 'pdrBytes' not in profile['limits']
    assert set(profile['normativeArtifactSha256']) == set(profile['normativeArtifacts'])
    for name, expected in profile['normativeArtifactSha256'].items():
        assert hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == expected, f'v2 normative artifact digest mismatch: {name}'
    abi = load('protocol/abi.json')
    assert abi['nativeBridgeProtocolVersion'] == 10
    assert [f['name'] for f in abi['vault']['functions']] == ['deposit', 'redeem', 'domain', 'config', 'state']
    assert len({e['selector'] for e in abi['vault']['errors']}) == len(abi['vault']['errors'])
    assert 'NATIVE_BRIDGE_PROTO_VERSION=10' in (ROOT / 'protocol/interop.md').read_text()


def check_erc20_profile():
    path = 'protocol/profile-erc20.json'
    profile = load(path)
    assert profile['nativeBridgeProtocolVersion'] == 11
    assert profile['config'] == {'version': 3, 'arity': 22, 'maxBytes': 480, 'segments': 64, 'buckets': 16}
    for name, expected in profile['normativeArtifactSha256'].items():
        assert hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == expected, f'ERC20 normative artifact digest mismatch: {name}'
    abi = load('protocol/abi-erc20.json')
    assert abi['nativeBridgeProtocolVersion'] == 11
    assert abi['vault']['depositEvent']['indexed'] == ['nonce', 'token']
    assert 'previewPayout(address,uint256)' in abi['vault']['functions']
    assert abi['vault']['payoutPreview'] == {'gasLimit': 350_000, 'successRevert': 'PayoutPreviewPassed()'}
    digest = hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
    for impl in ('packages/native-bridge-plugin/src/nb2/bridge.ts', 'crates/native-bridge-sdk-ext/src/nb2/bridge.rs'):
        assert digest in (ROOT / impl).read_text(), f'ERC20 semantic profile digest mismatch: {impl}'
    vectors = 'protocol/vectors/erc20-nb2/'
    generator = load(vectors + 'generator.json')
    assert hashlib.sha256((ROOT / (vectors + 'vectors.json')).read_bytes()).hexdigest() == generator['sha256'], 'ERC20 vector digest mismatch'
    deployed = generator['contracts']['sdkFixture']
    assert hashlib.sha256((ROOT / (vectors + deployed['file'])).read_bytes()).hexdigest() == deployed['sha256'], 'ERC20 deployed fixture digest mismatch'
    check_erc20_release(digest, profile)


def check_erc20_release(digest, profile):
    release = load('protocol/release-erc20-calibration.json')
    assert release['artifactVersion'] == 1 and release['semanticProfileSha256'] == digest
    assert release['admissionCaps'] == {
        'submittedGas': 24_000_000, 'calldataBytes': 393_216, 'signedBytes': 524_288,
        'predecessorReceiptBytes': B1_PREDECESSOR_RECEIPT_BYTES, 'startOperations': 16, 'resumeOperations': 8,
        'pages': 32, 'maxGapsPerCall': 1024, 'balanceProbeGas': profile['gasCaps']['balanceProbe'],
        'tokenTransferGas': profile['gasCaps']['tokenTransfer'], 'reserveSegments': 64,
    }
    evidence = release['evidence']
    assert isinstance(evidence, dict) and REQUIRED_ERC20_EVIDENCE <= evidence.keys(), 'missing required ERC20 evidence pin'
    manifest_bytes = None
    for name, expected in evidence.items():
        path = Path(name)
        assert path.parent == Path('protocol/calibration') and path.suffix == '.json'
        data = (ROOT / path).read_bytes()
        assert hashlib.sha256(data).hexdigest() == expected, f'ERC20 calibration evidence digest mismatch: {name}'
        if name == QUALIFIED_ERC20_MANIFEST:
            manifest_bytes = data
    qualified = release['fundingQualified']
    assert type(qualified) is bool, 'invalid ERC20 funding qualification flag'
    bounds = release['qualifiedBounds']
    fields(bounds, {'calls', 'arrivals', 'inclusionAndFunding'}, 'qualifiedBounds')
    complete = all(bound is not None for bound in bounds.values())
    assert not qualified or complete, 'ERC20 funding qualification requires all release bounds'
    gas_reserve = 0
    if manifest_bytes is not None:
        assert complete, 'ERC20 wallet manifest requires complete release bounds'
        raw_manifest = json.loads(manifest_bytes)
        assert isinstance(raw_manifest, dict) and isinstance(raw_manifest.get('pins'), dict), 'missing ERC20 wallet manifest pins'
        gas_reserve = decimal(raw_manifest['pins'].get('gasReserve'), 0, 2**256 - 1, 'manifest gas reserve')
    caps = release['admissionCaps']
    if any(bound is not None for bound in bounds.values()):
        deployment = release.get('deployment')
        check_erc20_deployment(deployment)
        live_exposure = check_erc20_bounds(bounds, caps, int(deployment['chainId']), gas_reserve)
    manifest = None
    if manifest_bytes is not None:
        manifest = read_erc20_wallet_manifest(manifest_bytes, bounds['arrivals']['maxObservedBacklog'], bounds['calls']['advanceBatch'])
        check_erc20_wallet_manifest(manifest, release['deployment'], digest, bounds, caps)
    if complete:
        # Fund the schedule the wallet can actually admit, using the reviewed service curve.
        schedule = manifest['b1Reserve'] if manifest else provisional_erc20_schedule(bounds, caps)
        check_erc20_reserve(bounds, int(schedule['advances']), int(schedule['calls']), live_exposure)
    wallet_enabled = manifest is not None and manifest['fundingQualified'] is True
    if qualified or wallet_enabled or QUALIFIED_ERC20_EVIDENCE in evidence:
        assert QUALIFIED_ERC20_EVIDENCE in evidence, 'missing deployment-specific ERC20 qualification evidence pin'
        record = load(QUALIFIED_ERC20_EVIDENCE)
        fields(record, {'deployment', 'semanticProfileSha256', 'qualifiedBoundsSha256', 'walletManifestSha256',
                        'supportingEvidence', 'reviewer', 'signature'}, 'qualification evidence')
        assert complete, 'qualification evidence requires complete release bounds'
        assert record['deployment'] == release['deployment'], 'qualification evidence deployment mismatch'
        assert record['semanticProfileSha256'] == digest, 'qualification evidence semantic profile mismatch'
        assert record['qualifiedBoundsSha256'] == canonical_sha256(bounds), 'qualification evidence bounds mismatch'
        hex_field(record['walletManifestSha256'], 64, 'walletManifestSha256')
        assert evidence.get(QUALIFIED_ERC20_MANIFEST) == record['walletManifestSha256'], 'missing or mismatched qualified ERC20 wallet manifest pin'
        assert not qualified or wallet_enabled, 'qualified ERC20 wallet manifest must enable funding'
        support = record['supportingEvidence']
        fields(support, set(bounds), 'qualification supporting evidence')
        for item in support.values():
            fields(item, {'path', 'sha256'}, 'supporting evidence pin')
            assert isinstance(item['path'], str), 'invalid ERC20 qualification evidence path'
        support_paths = {item['path'] for item in support.values()}
        assert len(support_paths) == len(bounds), 'ERC20 qualification sections need distinct evidence'
        if wallet_enabled:
            assert manifest['feeEnvelope']['bounds']['evidenceSha256'].removeprefix('0x') == support['inclusionAndFunding']['sha256'], (
                'wallet fee envelope is missing its verified inclusion and funding evidence')
            assert manifest['peakBounds']['evidenceSha256'].removeprefix('0x') == support['arrivals']['sha256'], (
                'wallet peak window is missing its verified arrivals evidence')
        for section, item in support.items():
            name = item['path']
            assert (evidence.get(name) == item['sha256'] and name in evidence
                    and name not in REQUIRED_ERC20_EVIDENCE | {QUALIFIED_ERC20_EVIDENCE, QUALIFIED_ERC20_MANIFEST}), (
                        'missing deployment-specific qualification supporting evidence pin')
            verified = load(name)
            fields(verified, {'section', 'deployment', 'semanticProfileSha256', 'boundsSha256', 'verifiedInputs'}, 'supporting evidence')
            assert verified['section'] == section and verified['deployment'] == release['deployment'], 'supporting evidence deployment or section mismatch'
            assert verified['semanticProfileSha256'] == digest and verified['boundsSha256'] == canonical_sha256(bounds[section]), 'supporting evidence bounds mismatch'
            inputs = verified['verifiedInputs']
            assert isinstance(inputs, dict) and inputs, 'missing verified qualification inputs'
            for path, digest_value in inputs.items():
                assert path not in support_paths and path not in REQUIRED_ERC20_EVIDENCE | {QUALIFIED_ERC20_EVIDENCE, QUALIFIED_ERC20_MANIFEST}, 'invalid qualification input'
                assert evidence.get(path) == digest_value and path in evidence, 'qualification input is not content-pinned'
        verify_erc20_review(record)


def canonical_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()


def canonical_sha256(value):
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def verify_erc20_review(record):
    # The trust roots live outside the candidate's release and evidence. A reviewer's
    # signature asserts independent verification of the section inputs and their claims.
    payload = {'review': record, 'reviewers': load('protocol/erc20-qualification-reviewers.json')}
    read_erc20_wallet_manifest(canonical_bytes(payload), '--review')


def fields(value, expected, label):
    assert isinstance(value, dict) and value.keys() == expected, f'invalid ERC20 {label} fields'


def uint(value, minimum, maximum, label):
    assert type(value) is int and minimum <= value <= maximum, f'invalid ERC20 {label}'
    return value


def decimal(value, minimum, maximum, label):
    assert isinstance(value, str) and re.fullmatch(r'0|[1-9][0-9]{0,77}', value), f'invalid ERC20 {label}'
    return uint(int(value), minimum, maximum, label)


def hex_field(value, digits, label, prefix=''):
    assert isinstance(value, str) and re.fullmatch(prefix + rf'[0-9a-f]{{{digits}}}', value), f'invalid ERC20 {label}'
    assert int(value, 16) != 0, f'zero ERC20 {label}'


def check_erc20_deployment(deployment):
    addresses = {'vault', 'recovery', 'token', 'factory'}
    hashes = {'executionGenesis', 'rootPin', 'pins', 'vaultRuntimeHash', 'recoveryRuntimeHash', 'tokenRuntimeHash',
              'factoryRuntimeHash', 'activationTx', 'emitterDigest'}
    fields(deployment, addresses | hashes | {'chainId', 'authorityProfileSha256', 'gammaSha256'}, 'deployment')
    decimal(deployment['chainId'], 1, 2**64 - 1, 'chainId')
    for name in addresses | hashes:
        hex_field(deployment[name], 40 if name in addresses else 64, name, '0x')
    for name in ('authorityProfileSha256', 'gammaSha256'):
        hex_field(deployment[name], 64, name)


def read_erc20_wallet_manifest(data, *arguments):
    source = Path(__file__).resolve().parent
    result = subprocess.run(['node', '--import', 'tsx', str(source / 'read_erc20_wallet_manifest.ts'), *map(str, arguments)],
                            cwd=source.parent, input=data, capture_output=True)
    assert result.returncode == 0, f'invalid qualified ERC20 wallet manifest: {result.stderr.decode().strip()}'
    return json.loads(result.stdout)


def check_erc20_wallet_manifest(manifest, deployment, digest, bounds, caps):
    assert manifest['semanticProfileSha256'] == digest, 'ERC20 wallet manifest gamma semantic profile mismatch'
    for name, actual in manifest['deployment'].items():
        assert actual == deployment[name], f'ERC20 wallet manifest {name} mismatch'
    arrivals, funding = bounds['arrivals'], bounds['inclusionAndFunding']
    fee_envelope = manifest['feeEnvelope']
    policy = fee_envelope['bounds']
    assert all(policy.get(k) == v for k, v in fee_policy(funding).items()), 'ERC20 wallet fee envelope mismatch'
    binding = fee_envelope['binding']
    for manifest_key, release_key in {'genesis': 'executionGenesis', 'vaultRuntime': 'vaultRuntimeHash', 'recoveryRuntime': 'recoveryRuntimeHash',
                                      'recoveryPins': 'pins', 'token': 'token', 'tokenRuntime': 'tokenRuntimeHash',
                                      'emitterDigest': 'emitterDigest'}.items():
        assert binding.get(manifest_key) == deployment[release_key], f'B1 ERC20 wallet {manifest_key} mismatch'
    assert binding.get('gammaSha256') == '0x' + deployment['gammaSha256'], 'B1 ERC20 wallet gamma mismatch'
    assert binding.get('profileSha256') == '0x' + digest, 'B1 ERC20 wallet profile mismatch'

    peak, reserve = manifest['peakBounds'], manifest['b1Reserve']
    assert peak['arrivals'] == arrivals['sealCurve'], 'B1 seal arrival curve differs from the verified curve'
    assert peak['maxRunCalls'] == funding['maxRunCalls'], 'B1 maxRunCalls mismatch'
    assert peak['advanceMs'] == arrivals['advanceWindowMs'], 'B1 advanceWindowMs mismatch'
    assert peak['ordinaryMs'] == funding['ordinaryInclusionMs'], 'B1 ordinaryInclusionMs mismatch'
    assert peak['serviceHorizonMs'] <= arrivals['qualifiedForMs'], 'B1 service horizon exceeds the qualified window'
    final_ms = peak['finalMs'] + peak['refreshMs']
    advances = int(reserve['advances'])
    progress_ms = int(reserve['durationMs']) - peak['holderWindowMs'] - advances * peak['advanceMs'] - final_ms
    assert progress_ms <= funding['progressWindowMs'], 'B1 progress exceeds the qualified window'
    assert final_ms <= arrivals['finalInclusionMs'], 'B1 final inclusion exceeds the qualified window'
    assert reserve['blocks'] <= funding['feeHorizon']['blocks'], 'B1 schedule exceeds the qualified block range'
    assert manifest['predecessorReceiptBytes'] == caps['predecessorReceiptBytes'], 'B1 predecessor receipt cap mismatch'
    limits = {'userGasLimit': 'submittedGas', 'maxEncodedTxBytes': 'signedBytes'}
    envelopes = bounds['calls']['envelopes']
    for name, field in limits.items():
        minimum = max(row[field] for rows in envelopes.values() for row in rows)
        decimal(manifest[name], minimum, caps[field], f'manifest {name}')
    assert manifest['returnReserveSegments'] == str(caps['reserveSegments']), 'ERC20 wallet manifest segment reserve mismatch'
    check_erc20_manifest_ranges(manifest, envelopes, caps, arrivals['maxObservedBacklog'] + caps['reserveSegments'])


def check_erc20_manifest_ranges(manifest, envelopes, caps, ordinary_need):
    expected = {(entry, i): row for entry, rows in envelopes.items() if entry != 'ordinary' for i, row in enumerate(rows)}
    covered = set()
    for entry in manifest['ranges']:
        fields(entry, {'minReceiptBytes', 'max', 'execution', 'maxGas', 'maxSignedBytes'} if 'maxGas' in entry else {'minReceiptBytes', 'max', 'execution'},
               'manifest recovery range')
        shape = entry['max']
        fields(shape, {'entry', 'operations', 'gaps', 'receiptBytes', 'calldataBytes', 'pages', 'openingBytes'}, 'manifest recovery shape')
        minimum_receipt = uint(entry['minReceiptBytes'], 0, caps['predecessorReceiptBytes'], 'manifest minimum receipt bytes')
        receipt = uint(shape['receiptBytes'], minimum_receipt, caps['predecessorReceiptBytes'], 'manifest maximum receipt bytes')
        operations = uint(shape['operations'], 0, caps['startOperations'], 'manifest operations')
        gaps = uint(shape['gaps'], 0, caps['maxGapsPerCall'], 'manifest gaps')
        pages = uint(shape['pages'], 0, caps['pages'], 'manifest pages')
        opening = uint(shape['openingBytes'], 0, caps['calldataBytes'], 'manifest opening bytes')
        calldata = uint(shape['calldataBytes'], 68, caps['calldataBytes'], 'manifest calldata bytes')
        execution = decimal(entry['execution'], 1, caps['submittedGas'], 'manifest execution gas')
        if shape['entry'] == 'run':
            assert operations > 0 and gaps == 0 and pages > 0, 'invalid ERC20 manifest Run range'
            keys = [('start', operations - 1)] if minimum_receipt == 0 else []
            if receipt > 0:
                keys.append(('resume', operations - 1))
        else:
            assert operations == pages == opening == 0 and receipt > 0, 'invalid ERC20 manifest gap range'
            assert shape['entry'] in {'advanceGaps', 'redeemRecovered'}, 'invalid ERC20 manifest recovery entry'
            keys = [(shape['entry'], gaps - int(shape['entry'] == 'advanceGaps'))]
        for key in keys:
            row = expected.get(key)
            assert row and execution == row['executionGas'] and calldata == row['calldataBytes'], 'ERC20 wallet manifest recovery range mismatch'
            if 'maxGas' in entry:
                assert entry['maxGas'] == str(row['submittedGas']) and entry['maxSignedBytes'] == row['signedBytes'], 'ERC20 wallet manifest recovery cap mismatch'
            # The wallet prices every future predecessor at the full receipt cap.
            if key[0] == 'start' or (minimum_receipt <= 1 and receipt == caps['predecessorReceiptBytes']):
                covered.add(key)
    assert covered == expected.keys(), 'incomplete ERC20 wallet manifest recovery ranges'
    ordinary = envelopes['ordinary']
    assert bool(manifest['ordinary']) == bool(ordinary), 'ERC20 wallet manifest ordinary ranges mismatch'
    if ordinary:
        assert any(int(quote['maxGaps']) >= ordinary_need for quote in manifest['ordinary']), 'ERC20 wallet manifest ordinary ranges cannot cover preflight history'
    # A small recovered suffix does not reduce the work of an ordinary call.
    for suffix, row in enumerate(ordinary):
        assert all(int(quote[field]) <= row[field] for quote in manifest['ordinary']
                   for field in ('calldataBytes', 'executionGas', 'submittedGas', 'signedBytes')), (
            f'ERC20 wallet manifest ordinary range exceeds reviewed envelope for suffix {suffix}')


def erc20_envelope_bytes(chain_id, calldata, gas):
    def prefix(n):
        return 1 if n <= 55 else 1 + (n.bit_length() + 7) // 8

    def integer(n):
        return 1 if n < 128 else 1 + (n.bit_length() + 7) // 8

    # Type 2, maximum nonce and fee widths, zero value, no access list, 32-byte r and s.
    body = integer(chain_id) + 9 + 33 + 33 + integer(gas) + 21 + 1 + prefix(calldata) + calldata + 1 + 1 + 33 + 33
    return 1 + prefix(body) + body


def check_erc20_calls(calls, caps, chain_id, gas_reserve):
    fields(calls, {'maxStartOperations', 'maxResumeOperations', 'advanceBatch', 'envelopes'}, 'calls')
    start = uint(calls['maxStartOperations'], 1, caps['startOperations'], 'Start operation cap')
    resume = uint(calls['maxResumeOperations'], 1, caps['resumeOperations'], 'Resume operation cap')
    batch = uint(calls['advanceBatch'], 1, caps['maxGapsPerCall'], 'advance batch')
    envelopes = calls['envelopes']
    fields(envelopes, {'start', 'resume', 'advanceGaps', 'redeemRecovered', 'ordinary'}, 'envelopes')
    lengths = {'start': start, 'resume': resume, 'advanceGaps': batch, 'redeemRecovered': batch}
    for entry in envelopes:
        rows = envelopes[entry]
        expected = lengths.get(entry, batch)
        assert isinstance(rows, list) and (len(rows) == expected or entry == 'ordinary' and not rows), f'incomplete ERC20 {entry} envelope'
        for row in rows:
            fields(row, {'calldataBytes', 'signedBytes', 'executionGas', 'submittedGas'}, f'{entry} call')
            calldata = uint(row['calldataBytes'], 68, caps['calldataBytes'], f'{entry} calldata')
            execution = uint(row['executionGas'], 1, caps['submittedGas'], f'{entry} execution gas')
            allowance = 500_000 if entry == 'redeemRecovered' else 0
            if entry == 'ordinary':
                allowance = max(500_000, gas_reserve)
            minimum = 21_000 + 16 * calldata + (6 * execution + 4) // 5 + allowance
            gas = uint(row['submittedGas'], minimum, caps['submittedGas'], f'{entry} submitted gas')
            uint(row['signedBytes'], erc20_envelope_bytes(chain_id, calldata, gas), caps['signedBytes'], f'{entry} signed bytes')


MAX_B1_BASE_FEE = 1 << 62
# The archived, certified ERC20 run spans 1,579 blocks from first signing reference through payout.
ERC20_MIN_FEE_BLOCKS = 1_579
B1_FEE_EXECUTION = '8cdc106ea4beb8c5f60950dcfe9dcdbe51a360ce'


def fee_policy(funding):
    fee = funding['feeHorizon']
    return {'assetClass': 'erc20-exact', 'baseFeeRule': fee.get('baseFeeRule', 'd2-protocol-maximum'),
            'baseFeeCeilingWei': fee.get('baseFeeCeilingWei', str(MAX_B1_BASE_FEE)),
            'inclusionTipWei': funding['priorityFeePerGas'], 'maxReplacementsPerNonce': funding['maxReplacementsPerNonce'],
            'replacementFeeCapWei': funding['maximumFeePerGas'] if funding['maxReplacementsPerNonce'] else '0',
            'ordinaryAttempts': funding['ordinaryAttempts'], 'maxTimeMs': funding['feeWindowMs'],
            'erc20Reference': {'block': fee['referenceBlock'], 'blockHash': fee['referenceBlockHash'],
                               'baseFeeWei': fee['referenceBaseFeePerGas'], 'throughBlock': fee['throughBlock'],
                               'ordinaryGasCapacity': fee['ordinaryGasCapacity'], 'liveFeeWei': fee['maximumLiveFeePerGas'],
                               'liveTipWei': fee['maximumLiveTipPerGas'], **({'d2': fee['d2']} if 'd2' in fee else {})}}


def check_fee_horizon(funding, caps):
    fee = funding['feeHorizon']
    deployment_bound = fee.get('baseFeeRule') == 'd2-deployment-bound'
    names = {'executionCommit', 'referenceBlock', 'referenceBlockHash', 'referenceBaseFeePerGas',
                 'ordinaryGasCapacity', 'blocks', 'throughBlock', 'minimumTipPerGas',
                 'maximumLiveFeePerGas', 'maximumLiveTipPerGas', 'maximumLiveGasLimit'}
    fields(fee, names | ({'baseFeeRule', 'baseFeeCeilingWei', 'd2'} if deployment_bound else set()), 'fee horizon')
    assert fee['executionCommit'] == B1_FEE_EXECUTION, 'unsupported ERC20 B1 fee execution pin'
    number = uint(fee['referenceBlock'], 0, 2**64 - 1, 'fee reference block')
    hex_field(fee['referenceBlockHash'], 64, 'fee reference block hash', '0x')
    blocks = uint(fee['blocks'], ERC20_MIN_FEE_BLOCKS, 2**64 - 1 - number, 'fee horizon blocks')
    assert type(fee['throughBlock']) is int and fee['throughBlock'] == number + blocks, 'invalid ERC20 fee horizon end block'
    ceiling = decimal(fee['baseFeeCeilingWei'], 1, MAX_B1_BASE_FEE, 'deployment base fee ceiling') if deployment_bound else MAX_B1_BASE_FEE
    decimal(fee['referenceBaseFeePerGas'], 1, ceiling, 'reference base fee')
    capacity = uint(fee['ordinaryGasCapacity'], caps['submittedGas'], 2**64 - 1, 'B1 ordinary gas capacity')
    assert capacity % 2 == 0, 'B1 ordinary gas capacity must be divisible by the elasticity'
    tip = decimal(fee['minimumTipPerGas'], 1, 2**256 - 1, 'minimum inclusion tip')
    assert int(funding['priorityFeePerGas']) >= tip, 'ERC20 priority fee is below the inclusion tip'
    live_fee = decimal(fee['maximumLiveFeePerGas'], 0, 2**256 - 1, 'highest live signed fee')
    live_gas = uint(fee['maximumLiveGasLimit'], 0, caps['submittedGas'], 'highest live signed gas limit')
    assert bool(live_fee) == bool(live_gas), 'incomplete ERC20 live replacement exposure'
    bid = read_erc20_wallet_manifest(canonical_bytes(fee_policy(funding)), '--fee-quote')['maximum']
    assert funding['maximumFeePerGas'] == bid['maxFeePerGas'] and funding['maximumPriorityFeePerGas'] == bid['maxPriorityFeePerGas'], (
        'ERC20 fee ceiling cannot cover the full block horizon and replacements at the qualified bid')
    return live_gas * live_fee


def check_erc20_bounds(bounds, caps, chain_id, gas_reserve):
    calls, arrivals, funding = (bounds[k] for k in ('calls', 'arrivals', 'inclusionAndFunding'))
    if calls is not None:
        check_erc20_calls(calls, caps, chain_id, gas_reserve)
    maximum = 2**64 - 1
    if arrivals is not None:
        names = {'maxObservedBacklog', 'peakSeals', 'elapsedMs', 'receiptP99Ms',
                 'advanceWindowMs', 'finalInclusionMs', 'qualifiedForMs'}
        fields(arrivals, names | {'sealCurve'}, 'arrivals')
        for name in names:
            uint(arrivals[name], int(name.endswith('Ms')), maximum, name)
        curve = arrivals['sealCurve']
        fields(curve, {'burst', 'periodMs', 'perPeriod'}, 'seal arrival curve')
        for name in curve:
            uint(curve[name], int(name == 'periodMs'), 2**53 - 1, name)
        assert arrivals['peakSeals'] <= seals_in_window(curve, arrivals['elapsedMs']), 'seal arrival curve undercounts observed seals'
        assert arrivals['advanceWindowMs'] >= arrivals['receiptP99Ms'], 'ERC20 advance window is below p99'
    live_exposure = 0
    if funding is not None:
        names = {'maxRunCalls', 'maxNonce', 'startingNonce', 'feeWindowMs', 'progressWindowMs',
                 'ordinaryAttempts', 'ordinaryInclusionMs', 'maxReplacementsPerNonce'}
        money = {'maximumFeePerGas', 'priorityFeePerGas', 'maximumPriorityFeePerGas', 'freeBalance', 'authorizedBudget'}
        fields(funding, names | money | {'feeHorizon'}, 'inclusion and funding')
        for name in names:
            uint(funding[name], int(name in {'maxRunCalls', 'feeWindowMs', 'progressWindowMs'}), maximum, name)
        for name in money:
            decimal(funding[name], int(name != 'priorityFeePerGas'), 2**256 - 1, name)
        assert int(funding['priorityFeePerGas']) <= int(funding['maximumFeePerGas']), 'ERC20 tip exceeds fee ceiling'
        assert funding['startingNonce'] <= funding['maxNonce'], 'invalid ERC20 nonce window'
        assert funding['ordinaryAttempts'] * funding['ordinaryInclusionMs'] <= funding['progressWindowMs'], 'ERC20 ordinary attempts exceed progress window'
        assert (funding['ordinaryAttempts'] == 0) == (funding['ordinaryInclusionMs'] == 0), 'invalid ERC20 ordinary inclusion window'
        live_exposure = check_fee_horizon(funding, caps)
    return live_exposure


def seals_in_window(curve, ms):
    if ms == 0:
        return 0
    period = curve['periodMs']
    return curve['burst'] + ((ms + period - 1) // period) * curve['perPeriod']


def provisional_erc20_schedule(bounds, caps):
    # A release still awaiting its wallet manifest uses the full reviewed progress window.
    calls, arrivals, funding = (bounds[k] for k in ('calls', 'arrivals', 'inclusionAndFunding'))
    curve = arrivals['sealCurve']
    progress = funding['progressWindowMs']
    advance, final = arrivals['advanceWindowMs'], arrivals['finalInclusionMs']
    assert seals_in_window(curve, final) <= 1, 'ERC20 final arrival bound exceeds one seal'
    net = calls['advanceBatch'] - seals_in_window(curve, advance)
    assert net > 0, 'invalid ERC20 catch-up bound'
    need = arrivals['maxObservedBacklog'] + caps['reserveSegments'] + seals_in_window(curve, progress)
    advances = (need + net - 1) // net
    continuation_ms = advances * advance + final
    assert continuation_ms <= arrivals['qualifiedForMs'], 'insufficient ERC20 service horizon'
    assert progress + continuation_ms <= funding['feeWindowMs'], 'insufficient ERC20 fee horizon'
    return {'advances': advances, 'calls': funding['maxRunCalls'] + advances + 1 + funding['ordinaryAttempts']}


def check_erc20_reserve(bounds, advances, required_nonces, live_exposure):
    calls, funding = bounds['calls'], bounds['inclusionAndFunding']
    envelopes = calls['envelopes']
    attempts = funding['ordinaryAttempts']
    assert bool(envelopes['ordinary']) == bool(attempts), 'inconsistent ERC20 ordinary policy'
    def exposure(entry):
        return max(live_exposure, max(row['submittedGas'] for row in envelopes[entry]) * int(funding['maximumFeePerGas']))

    start, resume = exposure('start'), exposure('resume')
    recovery = start + (funding['maxRunCalls'] - 1) * max(start, resume) + advances * exposure('advanceGaps') + exposure('redeemRecovered')
    ordinary = exposure('ordinary') if attempts else 0
    required_budget = max(recovery, ordinary) + attempts * ordinary
    assert required_budget <= min(int(funding['freeBalance']), int(funding['authorizedBudget'])), 'insufficient ERC20 funded reserve'
    assert funding['startingNonce'] + required_nonces - 1 <= funding['maxNonce'], 'insufficient ERC20 nonce reserve'


def main():
    check_v2_profile()
    check_erc20_profile()
    package = load('packages/native-bridge-plugin/package.json')
    assert package['private'] and package['license'] == 'MIT OR Apache-2.0'
    deps = package['dependencies']
    sp = load('vendor/state-transition-sdk.provenance.json')
    assert sp['repository'] == 'https://github.com/ristik/state-transition-sdk-js.git'
    assert sp['commit'] == SDK_JS_FORK_COMMIT and sp['version'] == SDK_JS_FORK_VERSION
    assert deps['@unicitylabs/state-transition-sdk'] == f"file:../../vendor/{sp['tarball']}"
    assert deps['@unicitylabs/bridge-core'] == 'file:../../vendor/unicitylabs-bridge-core-0.1.0-bridge.2.tgz'
    # one SDK copy for the plug-in and bridge-core: the root declares it and overrides every nested request with it
    root = load('package.json')
    assert root['dependencies']['@unicitylabs/state-transition-sdk'] == f"file:vendor/{sp['tarball']}"
    assert root['overrides'] == {'@unicitylabs/state-transition-sdk': '$@unicitylabs/state-transition-sdk'}
    sb = (ROOT / 'vendor' / sp['tarball']).read_bytes()
    assert hashlib.sha256(sb).hexdigest() == sp['sha256'], 'SDK SHA-256 mismatch'
    assert 'sha512-' + base64.b64encode(hashlib.sha512(sb).digest()).decode() == sp['integrity'], 'SDK integrity mismatch'
    with tarfile.open(ROOT / 'vendor' / sp['tarball']) as archive:
        packed = json.load(archive.extractfile('package/package.json'))
    assert packed['name'] == '@unicitylabs/state-transition-sdk' and packed['version'] == SDK_JS_FORK_VERSION
    lock = load('package-lock.json')
    copies = [name for name in lock['packages'] if name.endswith('node_modules/@unicitylabs/state-transition-sdk')]
    assert copies == ['node_modules/@unicitylabs/state-transition-sdk'], 'more than one SDK copy'
    sdk = lock['packages']['node_modules/@unicitylabs/state-transition-sdk']
    assert sdk['version'] == SDK_JS_FORK_VERSION and sdk['integrity'] == sp['integrity']
    p = load('vendor/bridge-core.provenance.json')
    assert p['commit'] == 'deb2b86c0a1fa0398928cb88caac9feccda6f4e9'
    assert p['version'] == '0.1.0-bridge.2'
    tar = ROOT / 'vendor' / p['tarball']
    b = tar.read_bytes()
    assert hashlib.sha256(b).hexdigest() == p['sha256'], 'bridge-core SHA-256 mismatch'
    assert 'sha512-' + base64.b64encode(hashlib.sha512(b).digest()).decode() == p['integrity'], 'bridge-core integrity mismatch'
    core = lock['packages']['node_modules/@unicitylabs/bridge-core']
    assert core['version'] == p['version'] and core['integrity'] == p['integrity']
    with tarfile.open(tar) as archive:
        upstream = json.load(archive.extractfile('package/package.json'))
    assert upstream['name'] == '@unicitylabs/bridge-core' and upstream['version'] == p['version']
    cargo = tomllib.loads((ROOT / 'crates/native-bridge-sdk-ext/Cargo.toml').read_text())
    assert cargo['package']['publish'] == {'workspace': True}
    rust = cargo['dependencies']['unicity-token']
    assert rust == {'git': 'https://github.com/ristik/state-transition-sdk-rust.git', 'rev': SDK_RUST_FORK_COMMIT, 'default-features': False, 'features': ['alloc']}
    for path in ROOT.rglob('Cargo.toml'):
        if 'target' in path.parts:
            continue
        text = path.read_text()
        assert '[patch' not in text and 'path =' not in text, 'patch/path dependency forbidden'
    clock = tomllib.loads((ROOT / 'Cargo.lock').read_text())
    sdk_rust = [p for p in clock['package'] if p['name'] == 'unicity-token']
    # the pin is the commit: the crate's own version string on the staging line is 3.0.1 (the SDK reconcile did not bump it), so no version is asserted
    assert len(sdk_rust) == 1
    assert sdk_rust[0]['source'].endswith('#' + SDK_RUST_FORK_COMMIT)
    print('protocol/dependency/ABI checks passed (no full installation authorization)')


if __name__ == '__main__':
    try:
        main()
    except (AssertionError, ValueError, KeyError) as exc:
        sys.exit(f'protocol: {exc}')
