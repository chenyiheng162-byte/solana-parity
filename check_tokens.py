#!/usr/bin/env python3
"""Check the signed messages and their effects in LiteSVM, without starting either RPC server."""
import base64
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from struct import pack
from types import SimpleNamespace

from solders.epoch_schedule import EpochSchedule
from solders.litesvm import LiteSVM
from solders.rent import Rent
from solders.token.state import Mint, TokenAccount, TokenAccountState
from solders.transaction import VersionedTransaction
from solders.transaction_metadata import FailedTransactionMetadata
from solders.transaction_status import InstructionErrorCustom, TransactionErrorInstructionError

if not __debug__:
    raise SystemExit('Run without -O to enable assertions.')

# Load the same registry as run.sh, leaving the command-line entry point out.
path = Path(__file__).resolve().with_name('parity.py')
source, entry, tail = path.read_text().rpartition('\nmain()')
assert entry and not tail.strip()
ns = {'__file__': str(path), '__name__': 'parity'}
exec(compile(source, str(path), 'exec'), ns)
ns['rpc'] = lambda side, *args: side.rpc(*args)
p = SimpleNamespace(**ns)

BOTH = {'mint', 'close_empty', 'delegate'}
SPLIT = {'frozen', 'close_full', 'over', 'revoked', 'wrong_mint', 'decimals'}
EXT = {'fee', 'wrong_fee', 'withdraw', 'no_memo', 'memo', 'default_frozen', 'default_thaw', 'scaled', 'permanent'}
ERRORS = dict(frozen=17, close_full=11, over=1, revoked=4, wrong_mint=4, decimals=18,
              wrong_fee=32, no_memo=36, default_frozen=17)
STEPS = dict(mint='ata issue', frozen='freeze pay', close_full='burn close',
             close_empty='burn_all close', delegate='freeze thaw approve spend', over='spend over',
             revoked='revoke spend', wrong_mint='burn wrong', decimals='pay precision',
             fee='fee', wrong_fee='ata wrong_fee', withdraw='harvest withdraw',
             no_memo='pay', memo='require memo pay', default_frozen='pay',
             default_thaw='reset unfreeze pay', permanent='change spend burn_delegate', scaled='update approve pay')


def failure(action):
    if action in ERRORS:
        index = len(STEPS[action].split()) - 1
        return TransactionErrorInstructionError(index, InstructionErrorCustom(ERRORS[action]))


def wire(message, ix):
    keys = message.account_keys
    return keys[ix.program_id_index], bytes(ix.data), [keys[i] for i in ix.accounts]


class Plan:
    """Independent wire layouts and instruction order for one program."""
    def __init__(self, vm, owner, program, action):
        def address(role):
            return p.key(f'tokens/{owner}/{program}/{role}').pubkey()

        self.program = program
        self.owner = owner
        self.mint = m = address('mint')
        self.delegate = d = address('delegate')
        self.recipient = r = address('recipient')
        self.refund = f = address('refund')
        holder = r if action == 'wrong_fee' else owner
        ata = p.P.find_program_address([bytes(holder), bytes(program), bytes(m)], p.ATA)[0]
        self.src = a = ata if action == 'mint' else address('source')
        self.dst = b = ata if action == 'wrong_fee' else address('destination')
        self.fee = program == p.T22 and action in ('fee', 'wrong_fee', 'withdraw', 'mint', 'close_full', 'decimals')
        self.permanent = program == p.T22 and action in ('wrong_mint', 'permanent')
        self.scaled = program == p.T22 and action in ('over', 'scaled')
        default = action.startswith('default_')
        required = action in ('memo', 'no_memo')
        self.has_dst = action not in ('mint', 'wrong_mint', 'close_full', 'close_empty')
        rent = vm.minimum_balance_for_rent_exemption
        mint_size = 82
        if self.fee or self.permanent or self.scaled or default:
            mint_size = 166 + 4 + (108 if self.fee else 32 if self.permanent else 56 if self.scaled else 1)
        src_size = 178 if self.fee else 165
        dst_size = 178 if self.fee else 171 if required else 165
        self.ata_size = 165 if program == p.TOKEN else 182

        def create(account, size):
            return p.SYS, pack('<IQQ32s', 0, rent(size), size, bytes(program)), [owner, account]

        def token(data, *keys):
            return program, data, list(keys)

        checked = pack('<BQB', 12, 301, 2)
        ops = {
            'create_mint': create(m, mint_size),
            'configure': token(pack('<BBB32sB32sHQ', 26, 0, 1, bytes(owner), 1, bytes(owner), 250, 50), m),
            'permanent': token(pack('<B32s', 35, bytes(d)), m),
            'change': token(pack('<BBB32s', 6, 2, 1, bytes(r)), a, owner),
            'scaled': token(bytes.fromhex('2b00') + bytes(owner) + pack('<d', 2), m),
            'update': token(pack('<BBdq', 43, 1, 3, 0), m, owner),
            'reset': token(bytes.fromhex('1c0101'), m, owner),
            'default': token(bytes.fromhex('1c0002'), m),
            'init': token(pack('<BB32sB32s', 20, 2, bytes(owner), 1, bytes(owner)), m),
            'create_src': create(a, src_size),
            'source': token(pack('<B32s', 18, bytes(owner)), a, m),
            'create_dst': create(b, dst_size),
            'destination': token(pack('<B32s', 18, bytes(r)), b, m),
            'require': token(bytes.fromhex('1e00'), b, r),
            'fund': (p.SYS, pack('<IQ', 2, rent(self.ata_size)), [owner, ata]),
            'ata': (p.ATA, b'\x01', [owner, ata, holder, m, p.SYS, program]),
            'issue': token(pack('<BQ', 7, 12345), m, a, owner),
            'wrong': token(pack('<BQ', 7, 1), m, a, d),
            'burn': token(pack('<BQ', 8, 345), a, m, owner),
            'burn_all': token(pack('<BQ', 8, 12345), a, m, owner),
            'burn_delegate': token(pack('<BQ', 8, 345), a, m, d),
            'freeze': token(b'\x0a', a, m, owner),
            'thaw': token(b'\x0b', a, m, owner),
            'unfreeze': token(b'\x0b', b, m, owner),
            'close': token(b'\x09', a, f, owner),
            'approve': token(pack('<BQ', 4, 400), a, d, owner),
            'revoke': token(b'\x05', a, owner),
            'pay': token(checked, a, m, b, owner),
            'spend': token(checked, a, m, b, d),
            'over': token(pack('<BQB', 12, 100, 2), a, m, b, d),
            'precision': token(pack('<BQB', 12, 301, 3), a, m, b, owner),
            'fee': token(pack('<BBQBQ', 26, 1, 1001, 2, 26), a, m, b, owner),
            'wrong_fee': token(pack('<BBQBQ', 26, 1, 1001, 2, 25), a, m, b, owner),
            'harvest': token(bytes.fromhex('1a04'), m, b),
            'withdraw': token(bytes.fromhex('1a02'), m, a, owner),
            'memo': (p.MEMO, b'invoice 17', []),
        }
        steps = ['create_mint']
        if self.fee:
            steps.append('configure')
        if self.permanent:
            steps.append('permanent')
        if self.scaled:
            steps.append('scaled')
        if default:
            steps.append('default')
        steps.append('init')
        if action == 'mint':
            steps.append('fund')
        else:
            steps.extend(['create_src', 'source'])
            if default:
                steps.append('thaw')
            steps.append('issue')
            if action == 'wrong_fee':
                steps.append('fund')
            elif self.has_dst:
                steps.extend(['create_dst', 'destination'])
            if action == 'no_memo':
                steps.append('require')
            if action in ('over', 'revoked'):
                steps.append('approve')
            if action == 'withdraw':
                steps.append('fee')
        self.setup = [ops[k] for k in steps]
        self.test = [ops[k] for k in STEPS[action].split()]
        self.inner = [token(bytes.fromhex('150700'), m), (p.SYS, pack('<IQ', 8, self.ata_size), [ata]),
                      (p.SYS, pack('<I32s', 1, bytes(program)), [ata]), token(b'\x16', ata),
                      token(pack('<B32s', 18, bytes(holder)), ata, m)]

    def state(self, vm, action, after):
        def data(key):
            acct = vm.get_account(key)
            assert acct.owner == self.program and acct.lamports == vm.minimum_balance_for_rent_exemption(len(acct.data))
            return acct.data

        raw = data(self.mint)
        mint = Mint.from_bytes(raw[:82])
        assert mint.decimals == 2 and mint.mint_authority == mint.freeze_authority == self.owner
        supply = 12345
        if (action == 'close_empty' and after) or (action == 'mint' and not after):
            supply = 0
        if after and action == 'permanent':
            supply -= 345
        assert mint.supply == supply
        if self.permanent:
            assert raw[166:] == pack('<HH32s', 12, 32, bytes(self.delegate))
        if self.scaled:
            factor = 3 if action == 'scaled' and after else 2
            assert raw[166:] == pack('<HH32sdqd', 25, 56, bytes(self.owner), factor, 0, factor)
        if self.fee:
            schedule = pack('<QQH', vm.get_clock().epoch, 50, 250)
            assert raw[166:] == pack('<HH32s32sQ', 1, 108, bytes(self.owner), bytes(self.owner), 0) + schedule * 2
        if action.startswith('default_'):
            state = 1 if after and action == 'default_thaw' else 2
            assert raw[166:] == pack('<HHB', 6, 1, state)

        def prefunded(key):
            account = vm.get_account(key)
            assert account.owner == p.SYS and not account.data
            assert account.lamports == vm.minimum_balance_for_rent_exemption(self.ata_size)

        if action == 'mint' and not after:
            prefunded(self.src)
            return
        if action == 'close_empty' and after:
            assert vm.get_account(self.src) is None
            assert vm.get_balance(self.refund) == vm.minimum_balance_for_rent_exemption(165)
            return
        source = data(self.src)
        if self.fee:
            immutable = pack('<HH', 7, 0) if action == 'mint' else b''
            assert source[166:] == immutable + pack('<HHQ', 2, 8, 0)
        src = TokenAccount.from_bytes(source[:165])
        owner = self.recipient if after and action == 'permanent' else self.owner
        assert src.mint == self.mint and src.owner == owner
        assert src.state == TokenAccountState.Initialized
        allowance = 400 if action in ('over', 'revoked') else 0
        if after and action in ('delegate', 'scaled'):
            allowance = 99 if action == 'delegate' else 400
        assert src.delegated_amount == allowance and src.delegate == (self.delegate if allowance else None)
        received = withheld = 0
        if action == 'wrong_fee':
            prefunded(self.dst)
        elif self.has_dst:
            dest = data(self.dst)
            dst = TokenAccount.from_bytes(dest[:165])
            assert dst.owner == self.recipient and dst.mint == self.mint
            frozen = action == 'default_frozen' or (action == 'default_thaw' and not after)
            assert dst.state == (TokenAccountState.Frozen if frozen else TokenAccountState.Initialized)
            if after and action in ('delegate', 'memo', 'default_thaw', 'permanent', 'scaled'):
                received = 301
            if action == 'withdraw' or (after and action == 'fee'):
                received = 975
                withheld = 0 if after and action == 'withdraw' else 26
            if self.fee:
                assert dest[166:] == pack('<HHQ', 2, 8, withheld)
            if action == 'no_memo' or (action == 'memo' and after):
                assert dest[166:] == pack('<HHB', 8, 1, 1)
            elif action == 'memo':
                assert dest[166:] == bytes(5)
            assert dst.amount == received
        assert src.amount == supply - received - withheld


class Offline:
    def __init__(self, name, action, programs, epoch):
        self.vm = vm = LiteSVM()
        self.schedule = EpochSchedule.default()
        if epoch:
            vm.set_rent(Rent(4000, 2.0, 50))
            clock = vm.get_clock()
            clock.slot = self.schedule.get_first_slot_in_epoch(epoch)
            clock.epoch = epoch
            clock.unix_timestamp += 1_800_000_000
            vm.set_clock(clock)
            vm.expire_blockhash()
        self.payer = p.key(name)
        assert not isinstance(vm.airdrop(self.payer.pubkey(), 10**9), FailedTransactionMetadata)
        self.plans = [Plan(vm, self.payer.pubkey(), program, action) for program in programs]
        self.pending = list(self.plans)
        self.count = 0

    def check_wire(self, tx, expected):
        assert len(bytes(tx)) <= 1232 and all(tx.verify_with_results())
        msg = tx.message
        actual = [wire(msg, ix) for ix in msg.instructions]
        assert actual == expected, (actual, expected)
        # Privileges are merged across instructions when the message is compiled.
        signers = {self.payer.pubkey()}
        writable = set(signers)
        for program, data, keys in expected:
            if program == p.SYS:
                writable.add(keys[1])
                if data[:4] == bytes(4):
                    signers.add(keys[1])
            elif program == p.ATA:
                writable.add(keys[1])
            elif program in (p.TOKEN, p.T22):
                tag = data[0]
                writable.add(keys[0])
                if tag in (7, 8, 9) or (tag == 26 and data[1] in (2, 4)):
                    writable.add(keys[1])
                if tag == 12 or data[:2] == bytes([26, 1]):
                    writable.add(keys[2])
                if tag in (4, 5, 6, 7, 8, 9, 10, 11, 12, 30) or (tag, data[1:2]) in (
                        (26, b'\x01'), (26, b'\x02'), (28, b'\x01'), (43, b'\x01')):
                    signers.add(keys[-1])
        h, keys = msg.header, msg.account_keys
        n = h.num_required_signatures
        assert set(keys[:n]) == signers
        assert set(keys[:n-h.num_readonly_signed_accounts] + keys[n:len(keys)-h.num_readonly_unsigned_accounts]) == writable
        self.count += len(actual)

    def rpc(self, method, params=None):
        if method == 'getEpochSchedule':
            return {'result': json.loads(self.schedule.to_json())}
        assert method == 'sendTransaction', method
        tx = VersionedTransaction.from_bytes(base64.b64decode(params[0]))
        self.check_wire(tx, self.pending.pop(0).setup)
        result = self.vm.send_transaction(tx)
        assert not isinstance(result, FailedTransactionMetadata), result
        self.signature = str(result.signature())
        return {'result': self.signature}

    def wait(self, sig):
        assert sig == self.signature
        return {'slot': self.vm.get_clock().slot, 'err': None}

    def check_views(self, options, tx):
        """Exercise the observer with real account bytes and synthetic parsed RPC fields."""
        out, replies = {}, {}
        epoch = self.vm.get_clock().epoch
        for key in options['look']:
            account = self.vm.get_account(key)
            raw = parsed = None
            if account:
                data = [base64.b64encode(account.data).decode(), 'base64']
                raw = {'lamports': account.lamports, 'data': data}
                parsed = {'lamports': account.lamports, 'data': data.copy()}
                if any(t.fee and key == t.mint for t in self.plans):
                    # Leave a deliberate offset in one schedule. It must survive normalization.
                    state = {'olderTransferFee': {'epoch': epoch}, 'newerTransferFee': {'epoch': epoch + 1}}
                    ext = {'extension': 'transferFeeConfig', 'state': state}
                    parsed['data'] = {'parsed': {'info': {'extensions': [ext]}}}
            out['account ' + str(key)[:8]] = raw
            replies[str(key)] = parsed

        sig = str(tx.signatures[0])
        message = {'instructions': [{'programId': str(tx.message.account_keys[ix.program_id_index])}
                                    for ix in tx.message.instructions]}
        balance = {'uiTokenAmount': {'uiAmount': 3.01, 'decimals': 2},
                   'owner': str(self.payer.pubkey()), 'programId': str(self.plans[0].program)}
        meta = {'innerInstructions': [{'index': 0, 'instructions': []}],
                'preTokenBalances': [balance], 'postTokenBalances': None}

        def reply(method, params):
            key, config = params
            assert config['encoding'] == 'jsonParsed' and config['commitment'] == 'confirmed'
            if method == 'getAccountInfo':
                return {'result': {'value': replies.pop(key)}}
            assert method == 'getTransaction' and key == sig and config['maxSupportedTransactionVersion'] == 0
            return {'result': {'transaction': {'message': message, 'signatures': [sig]}, 'meta': meta}}

        options['observe'](p.Side(SimpleNamespace(rpc=reply)), sig, out)
        assert not replies and out['parsed'] == {'message': message, 'meta': meta}
        for t in self.plans:
            if t.fee:
                data = out['parsed ' + str(t.mint)[:8]]['data']
                state = data['parsed']['info']['extensions'][0]['state']
                assert state == {'olderTransferFee': {'epoch': 0}, 'newerTransferFee': {'epoch': 1}}
        return out

    def run(self, name, action):
        vm = self.vm
        side = p.Side(self)
        side.blockhash = vm.latest_blockhash
        side.rent = vm.minimum_balance_for_rent_exemption
        side.wait = self.wait
        tx, options = p.CASES[name](side, self.payer)
        assert not self.pending and callable(options['observe'])
        addresses = [a for t in self.plans for a in ([t.mint, t.src, t.dst] if t.has_dst else [t.mint, t.src])]
        assert options['look'] == addresses
        self.check_wire(tx, [ix for t in self.plans for ix in t.test])
        for t in self.plans:
            t.state(vm, action, False)
        before = [vm.get_account(a) for a in addresses]
        sim = vm.simulate_transaction(tx)
        result = vm.send_transaction(tx)
        for r in (sim, result):
            if action in ERRORS:
                assert isinstance(r, FailedTransactionMetadata), r
                assert r.err() == failure(action), r
            else:
                assert not isinstance(r, FailedTransactionMetadata), r
        if action in ERRORS:
            assert before == [vm.get_account(a) for a in addresses]
        meta = result.meta() if isinstance(result, FailedTransactionMetadata) else result
        assert sim.meta().inner_instructions() == meta.inner_instructions()
        assert sim.meta().logs() == meta.logs()
        inner = [[wire(tx.message, i.instruction()) for i in group] for group in meta.inner_instructions()]
        if action == 'mint':
            assert inner == [self.plans[0].inner, [], self.plans[1].inner, []]
        elif action == 'wrong_fee':
            assert inner == [self.plans[0].inner, []], inner
        else:
            assert not any(inner)
        for t in self.plans:
            t.state(vm, action, True)
        keys = [a for t in self.plans for a in (t.mint, t.src, t.dst, t.delegate, t.refund, t.recipient)]
        return self.count, sum(map(len, inner)), meta.logs(), inner, keys, self.check_views(options, tx)


def check(name):
    action = name.removeprefix('tokens_')
    programs = [p.TOKEN, p.T22] if action in BOTH else [p.T22 if action.startswith('22_') or action in EXT else p.TOKEN]
    action = action.removeprefix('22_')
    first = Offline(name, action, programs, 0).run(name, action)
    second = Offline(name, action, programs, 7).run(name, action)
    assert first == second, name
    return first


def main():
    names = [n for n in p.CASES if n.startswith('tokens_')]
    assert set(names) == {'tokens_' + n for n in BOTH | SPLIT | EXT} | {'tokens_22_' + n for n in SPLIT}
    keys = set()
    outer = inner = failed = 0
    with ThreadPoolExecutor(8) as pool:
        for name, result in zip(names, pool.map(check, names)):
            count, nested, _, _, addresses, _ = result
            outer += count
            inner += nested
            for a in [p.key(name).pubkey(), *addresses]:
                assert a not in keys
                keys.add(a)
            action = name.removeprefix('tokens_').removeprefix('22_')
            error = failure(action)
            failed += int(error is not None)
            print(f'{name}:', f'InstructionError({error.index}, Custom({ERRORS[action]}))' if error else 'success')
    print(f'{len(names)} cases, {len(names) - failed} successful, {failed} expected failures, two rent and epoch settings.')
    print(f'Per setting: {outer} setup and test instructions, {inner} inner instructions. All checks passed.')


if __name__ == '__main__':
    main()
