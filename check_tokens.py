#!/usr/bin/env python3
"""Check the signed messages and their effects in LiteSVM, without starting either RPC server."""
import base64
import json
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from heapq import nlargest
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
SCANS = {'reads', 'reads_zero', 'future', 'active', 'interest_zero', 'interest'}
VIEWS = SCANS | {'simulation', 'group', 'nontransferable', 'reuse'}
EXT.update(VIEWS)
ERRORS = dict(frozen=17, close_full=11, over=1, revoked=4, wrong_mint=4, decimals=18,
              wrong_fee=32, no_memo=36, default_frozen=17)
STEPS = dict(mint='ata issue', frozen='freeze pay', close_full='burn close',
             close_empty='burn_all close', delegate='freeze thaw approve spend', over='spend over',
             revoked='revoke spend', wrong_mint='burn wrong', decimals='pay precision',
             fee='fee', wrong_fee='ata wrong_fee', withdraw='harvest withdraw',
             no_memo='pay', memo='require memo pay', default_frozen='pay',
             default_thaw='reset unfreeze pay', permanent='change spend burn_delegate', scaled='update approve pay')


STEPS.update(reads='approve approve_dst', reads_zero='burn_all approve approve_dst',
             future='later pay approve approve_dst', active='update pay approve approve_dst',
             interest_zero='pay approve approve_dst', interest='pay approve approve_dst',
             simulation='ata fee', group='redirect', nontransferable='more',
             reuse='burn_all refund create_src recreate reissue')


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
        self.other = other = address('other')
        holder = r if action in ('wrong_fee', 'simulation') else owner
        ata = p.P.find_program_address([bytes(holder), bytes(program), bytes(m)], p.ATA)[0]
        self.src = a = ata if action == 'mint' else address('source')
        self.dst = b = ata if action in ('wrong_fee', 'simulation') else address('destination')
        self.fee = program == p.T22 and action in ('fee', 'wrong_fee', 'withdraw', 'mint', 'close_full', 'decimals', 'simulation', 'reads', 'reads_zero')
        self.permanent = program == p.T22 and action in ('wrong_mint', 'permanent', 'group')
        self.scaled = program == p.T22 and action in ('over', 'scaled', 'future', 'active')
        default = action.startswith('default_')
        required = action in ('memo', 'no_memo')
        self.has_dst = action not in ('mint', 'wrong_mint', 'close_full', 'close_empty', 'group', 'nontransferable', 'reuse')
        rent = vm.minimum_balance_for_rent_exemption
        mint_size = 82
        if self.fee or self.permanent or self.scaled or default:
            mint_size = 166 + 4 + (108 if self.fee else 32 if self.permanent else 56 if self.scaled else 1)
        self.rate = 500 if action == 'interest' else 0
        mint_size = dict(group=270, nontransferable=170, interest=222, interest_zero=222).get(action, mint_size)
        src_size = 178 if self.fee else 174 if action == 'nontransferable' else 165
        dst_size = 178 if self.fee else 171 if required else 165
        self.ata_size = 165 if program == p.TOKEN else 182

        def create(account, size):
            return p.SYS, pack('<IQQ32s', 0, rent(size), size, bytes(program)), [owner, account]

        def token(data, *keys):
            return program, data, list(keys)

        checked = pack('<BQB', 12, 301, 2)
        ops = {
            'later': token(pack('<BBdq', 43, 1, 3, 4102444800), m, owner),
            'interest': token(pack('<BB32sh', 33, 0, bytes(owner), self.rate), m),
            'approve_dst': token(pack('<BQ', 4, 400), b, d, owner),
            'pointer': token(pack('<BB32s32s', 40, 0, bytes(owner), bytes(m)), m),
            'redirect': token(pack('<BB32s', 40, 1, bytes(r)), m, owner),
            'restrict': token(b'\x20', m),
            'immutable': token(b'\x16', a),
            'more': token(pack('<BQ', 7, 100), m, a, owner),
            'second': create(other, 82),
            'init_other': token(pack('<BB32sB', 20, 3, bytes(owner), 0), other),
            'refund': token(b'\x09', a, owner, owner),
            'recreate': token(pack('<B32s', 18, bytes(r)), a, other),
            'reissue': token(pack('<BQ', 7, 789), other, a, owner),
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
            'destination': token(pack('<B32s', 18, bytes(owner if action in SCANS else r)), b, m),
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
        if action == 'group':
            steps.append('pointer')
        if action == 'nontransferable':
            steps.append('restrict')
        if action.startswith('interest'):
            steps.append('interest')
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
            if action == 'reuse':
                steps.extend(['second', 'init_other'])
            steps.append('create_src')
            if action == 'nontransferable':
                steps.append('immutable')
            steps.append('source')
            if default:
                steps.append('thaw')
            steps.append('issue')
            if action in ('wrong_fee', 'simulation'):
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
        if (action in ('close_empty', 'reads_zero', 'reuse') and after) or (action == 'mint' and not after):
            supply = 0
        if after and action == 'permanent':
            supply -= 345
        if action == 'nontransferable' and after:
            supply += 100
        assert mint.supply == supply
        if self.permanent:
            prefix = b''
            if action == 'group':
                target = self.recipient if after else self.mint
                prefix = pack('<HH32s32s', 20, 64, bytes(self.owner), bytes(target))
            assert raw[166:] == prefix + pack('<HH32s', 12, 32, bytes(self.delegate))
        if action == 'nontransferable':
            assert raw[166:] == pack('<HH', 9, 0)
        if action.startswith('interest'):
            now = vm.get_clock().unix_timestamp
            assert raw[166:] == pack('<HH32sqhqh', 10, 52, bytes(self.owner), now, self.rate, now, self.rate)
        if self.scaled:
            factor = 3 if action in ('scaled', 'active') and after else 2
            when = 4102444800 if action == 'future' and after else 0
            assert raw[166:] == pack('<HH32sdqd', 25, 56, bytes(self.owner), factor, when, 3 if when else factor)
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
        if action == 'nontransferable':
            assert source[166:] == pack('<HHHH', 7, 0, 13, 0)
        if action == 'reuse':
            other = Mint.from_bytes(data(self.other))
            assert other.decimals == 3 and other.supply == (789 if after else 0)
            if after:
                assert src.mint == self.other and src.owner == self.recipient and src.amount == 789
                assert src.state == TokenAccountState.Initialized and src.delegate is None
                return
        owner = self.recipient if after and action == 'permanent' else self.owner
        assert src.mint == self.mint and src.owner == owner
        assert src.state == TokenAccountState.Initialized
        allowance = 400 if action in ('over', 'revoked') else 0
        if after and action in SCANS | {'delegate', 'scaled'}:
            allowance = 99 if action == 'delegate' else 400
        assert src.delegated_amount == allowance and src.delegate == (self.delegate if allowance else None)
        received = withheld = 0
        if action == 'wrong_fee' or (action == 'simulation' and not after):
            prefunded(self.dst)
        elif self.has_dst:
            dest = data(self.dst)
            dst = TokenAccount.from_bytes(dest[:165])
            assert dst.owner == (self.owner if action in SCANS else self.recipient) and dst.mint == self.mint
            if action in SCANS:
                assert dst.delegated_amount == allowance and dst.delegate == src.delegate
            frozen = action == 'default_frozen' or (action == 'default_thaw' and not after)
            assert dst.state == (TokenAccountState.Frozen if frozen else TokenAccountState.Initialized)
            if after and action in ('delegate', 'memo', 'default_thaw', 'permanent', 'scaled', 'future', 'active', 'interest', 'interest_zero'):
                received = 301
            if action == 'withdraw' or (after and action in ('fee', 'simulation')):
                received = 975
                withheld = 0 if after and action == 'withdraw' else 26
            if self.fee:
                prefix = pack('<HH', 7, 0) if action == 'simulation' else b''
                assert dest[166:] == prefix + pack('<HHQ', 2, 8, withheld)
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
        self.action = action
        self.simulated = {}
        self.responses = {}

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
                        (26, b'\x01'), (26, b'\x02'), (28, b'\x01'), (43, b'\x01'), (40, b'\x01')):
                    signers.add(keys[-1])
        h, keys = msg.header, msg.account_keys
        n = h.num_required_signatures
        assert set(keys[:n]) == signers
        assert set(keys[:n-h.num_readonly_signed_accounts] + keys[n:len(keys)-h.num_readonly_unsigned_accounts]) == writable
        self.count += len(actual)

    def rpc(self, method, params=None):
        if method == 'simulateTransaction':
            return self.simulation_reply(params)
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

    def simulation_reply(self, params):
        tx = VersionedTransaction.from_bytes(base64.b64decode(params[0]))
        t, = self.plans
        keys = [t.mint, t.src, t.dst]
        encoding = params[1]['accounts']['encoding']
        assert encoding in ('base64', 'jsonParsed') and encoding not in self.simulated
        assert params[1] == {'encoding': 'base64', 'innerInstructions': True, 'commitment': 'confirmed',
                             'accounts': {'encoding': encoding, 'addresses': list(map(str, keys))}}
        before = {a: self.vm.get_account(a) for a in keys}
        sim = self.vm.simulate_transaction(tx)
        assert not isinstance(sim, FailedTransactionMetadata)
        assert before == {a: self.vm.get_account(a) for a in keys}
        post = before | dict(sim.post_accounts())  # The read-only mint is absent from the write set.
        self.simulated[encoding] = (tx, post)
        accounts = [self.account(a, post[a], encoding) for a in keys]
        reply = {'result': {'value': {'accounts': accounts, **self.balances(tx, sim, before, post)}}}
        self.responses[encoding] = deepcopy(reply)
        return reply

    def amount(self, units, decimals=2, ledger=False):
        value = units / (10 ** decimals)
        if not ledger:
            if self.action in ('active', 'future'):
                value *= 3 if self.action == 'active' else 2
            if self.action == 'interest' and self.vm.get_clock().epoch:
                # Exercise a full year of elapsed time in the second fixture.
                from math import exp
                value *= exp(0.05)
        text = f'{value:.{decimals}f}'.rstrip('0').rstrip('.')
        return dict(amount=str(units), decimals=decimals,
                    uiAmount=None if ledger and not units else float(text), uiAmountString=text)

    def account(self, key, acct, encoding='jsonParsed'):
        """Use VM bytes for the account state and model only the RPC conversion."""
        t, = self.plans
        raw = acct.data
        result = dict(lamports=acct.lamports, space=len(raw), owner=str(acct.owner))
        if encoding == 'base64':
            return dict(result, data=[base64.b64encode(raw).decode(), encoding])
        extensions = []
        if key in (t.mint, t.other):
            mint = Mint.from_bytes(raw[:82])
            kind, info = 'mint', dict(supply=str(mint.supply), decimals=mint.decimals)
            if self.action == 'group':
                extensions = [dict(extension='groupPointer', state=dict(authority=str(t.owner), groupAddress=str(t.recipient))),
                              dict(extension='permanentDelegate', state=dict(delegate=str(t.delegate)))]
            if self.action == 'nontransferable':
                extensions = [dict(extension='nonTransferable')]
            if self.action.startswith('interest'):
                now = self.vm.get_clock().unix_timestamp
                state = dict(initializationTimestamp=now, lastUpdateTimestamp=now, rateAuthority=str(t.owner),
                             currentRate=t.rate, preUpdateAverageRate=t.rate)
                extensions = [dict(extension='interestBearingConfig', state=state)]
            if t.scaled:
                future = self.action == 'future'
                state = dict(authority=str(t.owner), multiplier='2' if future else '3', newMultiplier='3',
                             newMultiplierEffectiveTimestamp=4102444800 if future else 0)
                extensions = [dict(extension='scaledUiAmountConfig', state=state)]
            if t.fee:
                epoch = self.vm.get_clock().epoch
                state = dict(olderTransferFee=dict(epoch=epoch), newerTransferFee=dict(epoch=epoch))
                extensions = [dict(extension='transferFeeConfig', state=state)]
        else:
            account = TokenAccount.from_bytes(raw[:165])
            decimals = 3 if account.mint == t.other else 2
            kind, info = 'account', dict(owner=str(account.owner), mint=str(account.mint),
                                         tokenAmount=self.amount(account.amount, decimals))
            if account.delegate:
                info.update(delegate=str(account.delegate), delegatedAmount=self.amount(account.delegated_amount))
            if self.action == 'nontransferable':
                extensions = [dict(extension='immutableOwner'), dict(extension='nonTransferableAccount')]
            if t.fee:
                if key == t.dst and self.action == 'simulation':
                    extensions.append(dict(extension='immutableOwner'))
                extensions.append(dict(extension='transferFeeAmount',
                                       state=dict(withheldAmount=int.from_bytes(raw[-8:], 'little'))))
        if extensions:
            info['extensions'] = extensions[::-1] if self.vm.get_clock().epoch else extensions
        return dict(result, data=dict(parsed=dict(type=kind, info=info), space=len(raw), program='spl-token-2022'))

    def balances(self, tx, sim, before, after):
        t, = self.plans

        def entries(snapshot):
            rows = []
            for a in (t.src, t.dst):
                if a not in tx.message.account_keys or a not in snapshot or snapshot[a].owner != p.T22:
                    continue
                account = TokenAccount.from_bytes(snapshot[a].data[:165])
                mint = Mint.from_bytes(snapshot[account.mint].data[:82])
                rows.append(dict(accountIndex=tx.message.account_keys.index(a), owner=str(account.owner),
                                 programId=str(p.T22), mint=str(account.mint),
                                 uiTokenAmount=self.amount(account.amount, mint.decimals, ledger=True)))
            return sorted(rows, key=lambda row: row['accountIndex'])

        groups = []
        for i, group in enumerate(sim.meta().inner_instructions()):
            if group:
                ops = [wire(tx.message, nested.instruction()) for nested in group]
                assert ops == t.inner
                types = ['getAccountDataSize', 'allocate', 'assign', 'initializeImmutableOwner', 'initializeAccount3']
                groups.append(dict(index=i, instructions=[dict(programId=str(op[0]), parsed=dict(type=kind))
                                                          for op, kind in zip(ops, types)]))
        return dict(preTokenBalances=entries(before), postTokenBalances=entries(after), innerInstructions=groups)

    def new_views(self, action, options, tx, before, sim):
        t, = self.plans
        addresses = options['look']
        after = {a: self.vm.get_account(a) for a in addresses}
        meta = self.balances(tx, sim, dict(zip(addresses, before)), after)
        sig = str(tx.signatures[0])
        out = {'account ' + str(a)[:8]: self.account(a, v, 'base64') for a, v in after.items()}
        parsed = {str(a): self.account(a, v) for a, v in after.items()}
        config = dict(commitment='confirmed', encoding='jsonParsed')
        expected = {}
        clocks = []

        def expect(method, params, result):
            key = (method, json.dumps(params, sort_keys=True))
            assert key not in expected
            expected[key] = deepcopy(result)

        expect('getTransaction', [sig, {**config, 'maxSupportedTransactionVersion': 0}],
               dict(transaction=dict(message={}), meta=meta))
        for key, acct in parsed.items():
            expect('getAccountInfo', [key, config], dict(value=acct))
        if action == 'interest':
            clock = self.vm.get_clock()
            if clock.epoch:
                clock.unix_timestamp += 31556736
            clocks = [base64.b64encode(bytes(clock)).decode()] * 2
        if action in SCANS:
            confirmed = dict(commitment='confirmed')
            mint = str(t.mint)
            keys = sorted(map(str, [t.src, t.dst]), reverse=bool(self.vm.get_clock().epoch))
            rows = [dict(pubkey=k, account=parsed[k]) for k in keys]
            largest = []
            for k in keys:
                amount = parsed[k]['data']['parsed']['info']['tokenAmount']
                expect('getTokenAccountBalance', [k, confirmed], dict(value=amount))
                largest.append(dict(address=k, **amount))
            supply = Mint.from_bytes(after[t.mint].data[:82]).supply
            expect('getTokenSupply', [mint, confirmed], dict(value=self.amount(supply)))
            expect('getTokenLargestAccounts', [mint, confirmed], dict(value=largest))
            expect('getMultipleAccounts', [sorted(parsed), config], dict(value=[parsed[k] for k in sorted(parsed)]))
            filters = [{'dataSize': len(after[t.src].data)}, {'memcmp': {'offset': 0, 'bytes': mint}}]
            expect('getProgramAccounts', [str(p.T22), {**config, 'filters': filters}], rows)
            for method, who in [('getTokenAccountsByOwner', t.owner), ('getTokenAccountsByDelegate', t.delegate)]:
                for selector in [dict(mint=mint), dict(programId=str(p.T22))]:
                    expect(method, [str(who), selector, config], dict(value=rows))

        def reply(method, params):
            if method == 'getAccountInfo' and params[0] == str(p.CLOCK):
                assert params[1] == dict(commitment='confirmed', encoding='base64')
                return {'result': {'value': {'data': [clocks.pop(), 'base64']}}}
            return {'result': expected.pop((method, json.dumps(params, sort_keys=True)))}

        options['observe'](p.Side(SimpleNamespace(rpc=reply)), sig, out)
        assert not expected and not clocks and out['parsed']['meta'] == meta
        for a in addresses:
            for prefix in ('account ', 'parsed '):
                assert out[prefix + str(a)[:8]]['aboveRent'] == 0
        if action in SCANS:
            orders = [k for k in out if k.startswith('order ')]
            assert len(orders) == 6
            assert all(out[order] == keys for order in orders)
            multiple = out['getMultipleAccounts']['result']['value']
            assert multiple == [out['parsed ' + k[:8]] for k in sorted(parsed)]
            assert out['getTokenSupply']['result']['value']['amount'] == str(supply)
            for index, k in enumerate(sorted(keys)):
                account = out['parsed ' + k[:8]]
                assert account['data']['parsed']['info']['delegatedAmount']['amount'] == '400'
                amount = account['data']['parsed']['info']['tokenAmount']
                assert amount['decimals'] == 2 and isinstance(amount['amount'], str)
                assert out['getTokenAccountBalance ' + k]['result']['value'] == amount
                for order in orders:
                    result = out[order[6:]]['result']
                    rows = result if isinstance(result, list) else result['value']
                    assert len(rows) == 2
                    row = rows[index]
                    if 'address' in row:
                        assert row == dict(address=k, **amount)
                    else:
                        assert row == dict(pubkey=k, account=account)
            if action == 'interest':
                assert out['getTokenSupply']['result']['value']['uiAmount'] == '<accrued number>'
        if action == 'reuse':
            pre, = meta['preTokenBalances']
            post, = meta['postTokenBalances']
            assert pre['accountIndex'] == post['accountIndex'] == tx.message.account_keys.index(t.src)
            assert (pre['mint'], pre['owner'], pre['uiTokenAmount']) == (str(t.mint), str(t.owner), self.amount(12345))
            assert (post['mint'], post['owner'], post['uiTokenAmount']) == (str(t.other), str(t.recipient), self.amount(789, 3))
        if action == 'simulation':
            assert set(self.simulated) == {'jsonParsed', 'base64'}
            for encoding, (signed, snapshot) in self.simulated.items():
                assert signed == tx and all(snapshot[k] == after[k] for k in after)
                value = out['simulate ' + encoding]['result']['value']
                assert all(value[k] == v for k, v in meta.items())
                assert len(value['innerInstructions'][0]['instructions']) == 5
                prefix = 'account ' if encoding == 'base64' else 'parsed '
                assert value['accounts'] == [out[prefix + str(k)[:8]] for k in addresses]
            assert {tx.message.account_keys[v['accountIndex']]: v['uiTokenAmount']['amount']
                    for v in meta['postTokenBalances']} == {t.src: '11344', t.dst: '975'}
            if self.vm.get_clock().epoch == 0:
                check_new(tx, t, self.responses, after)
        return p.tidy(out, {}, {})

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
        if action == 'reuse':
            addresses.insert(1, self.plans[0].other)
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
        elif action in ('wrong_fee', 'simulation'):
            assert inner == [self.plans[0].inner, []], inner
        else:
            assert not any(inner)
        for t in self.plans:
            t.state(vm, action, True)
        keys = [a for t in self.plans for a in (t.mint, t.src, t.dst, t.delegate, t.refund, t.recipient)]
        if action == 'reuse':
            keys.append(self.plans[0].other)
        views = self.new_views(action, options, tx, before, sim) if action in VIEWS else self.check_views(options, tx)
        return self.count, sum(map(len, inner)), meta.logs(), inner, keys, views


def check_new(tx, plan, responses, after):
    """Change one raw RPC leaf at a time, then run the production normalization and classifier."""
    reserves = {a: after[a].lamports for a in (plan.mint, plan.src, plan.dst)}
    fixture = SimpleNamespace(reserves=reserves, epochs={plan.mint: 0})

    def observe(replies):
        def rpc(method, params):
            assert method == 'simulateTransaction'
            return replies[params[1]['accounts']['encoding']]
        result = p.tk_simulations(p.Side(SimpleNamespace(rpc=rpc)), tx, fixture)
        return p.tidy(result, {}, {})

    baseline = observe(deepcopy(responses))
    assert not list(p.diff(baseline, observe(deepcopy(responses))))
    for field in ('amount', 'withheldAmount', 'type'):
        changed = deepcopy(responses)
        value = changed['jsonParsed']['result']['value']
        if field == 'amount':
            value['postTokenBalances'][0]['uiTokenAmount'][field] = '999'
        elif field == 'withheldAmount':
            extensions = value['accounts'][2]['data']['parsed']['info']['extensions']
            fee = next(e for e in extensions if e['extension'] == 'transferFeeAmount')
            assert fee['state'][field] == 26
            fee['state'][field] = '26'  # Same digits, wrong JSON type.
        else:
            value['innerInstructions'][0]['instructions'][1]['parsed'][field] = 'assign'
        mutated = observe(changed)
        for left, right in [(mutated, baseline), (baseline, mutated)]:
            diff, = p.diff(left, right)
            assert diff[0].endswith('.' + field) and field not in p.KNOWN
            assert p.number('tokens_simulation', diff) is None, diff


def check_largest_tie(name, epoch):
    offline = Offline(name, 'largest_tie', [], epoch)
    vm, payer = offline.vm, offline.payer.pubkey()
    side = p.Side(offline)
    side.blockhash = vm.latest_blockhash
    side.rent = vm.minimum_balance_for_rent_exemption
    side.wait = offline.wait

    def address(role):
        return p.key(f'tokens/{payer}/{p.TOKEN}/{role}').pubkey()

    def create(key, size):
        return p.SYS, pack('<IQQ32s', 0, side.rent(size), size, bytes(p.TOKEN)), [payer, key]

    mint = address('mint')
    accounts = [address(f'account/{i}') for i in range(23)]
    owners = [address(f'owner/{i}') for i in range(23)]
    offline.pending.append(SimpleNamespace(setup=[
        create(mint, 82), (p.TOKEN, pack('<BB32sB', 20, 2, bytes(payer), 0), [mint])]))
    batches = []
    for i, (account, owner) in enumerate(zip(accounts, owners)):
        if i % 4 == 0:
            batches.append([])
        batches[-1].extend([create(account, 165),
                            (p.TOKEN, pack('<B32s', 18, bytes(owner)), [account, mint]),
                            (p.TOKEN, pack('<BQ', 7, 100), [mint, account, payer])])
    offline.pending.extend(SimpleNamespace(setup=batch) for batch in batches)
    tx, options = p.CASES[name](side, offline.payer)
    assert not offline.pending
    offline.check_wire(tx, [(p.TOKEN, pack('<BQ', 7, 100), [mint, accounts[-1], payer])])
    sim = vm.simulate_transaction(tx)
    result = vm.send_transaction(tx)
    for r in (sim, result):
        assert not isinstance(r, FailedTransactionMetadata), r
    assert sim.meta().logs() == result.logs() and not any(result.inner_instructions())

    # Derive the reference ranking from executed account data, independently of the case.
    state = Mint.from_bytes(vm.get_account(mint).data)
    assert state.supply == 2400 and state.decimals == 2
    balances = {}
    for a, owner in zip(accounts, owners):
        token = TokenAccount.from_bytes(vm.get_account(a).data)
        assert token.mint == mint and token.owner == owner and token.state == TokenAccountState.Initialized
        balances[a] = token.amount
    assert len(set(owners)) == len(balances) == 23
    assert list(balances.values()) == [100] * 22 + [200]
    top = nlargest(20, balances, key=lambda a: (balances[a], bytes(a)))
    assert set(top) != set(nlargest(20, balances, key=lambda a: (balances[a], str(a))))
    rows = [dict(address=str(a), **offline.amount(balances[a])) for a in top]

    def observe(side_name, values):
        # Offline RPC dispatches through side.name.rpc. Preserve the real side name check.
        class Fixture(str):
            def rpc(self, method, params):
                assert method == 'getTokenLargestAccounts' and params == [str(mint), {'commitment': 'confirmed'}]
                return {'result': {'value': deepcopy(values)}}

        out = {}
        options['observe'](p.Side(Fixture(side_name)), str(tx.signatures[0]), out)
        return p.tidy(out, {}, {})

    def expect_failure(side_name, values, reason):
        try:
            observe(side_name, values)
        except AssertionError as error:
            assert reason in str(error), error
        else:
            raise AssertionError(f'{side_name} accepted an incorrect top 20')

    members, order = 'members getTokenLargestAccounts', 'order getTokenLargestAccounts'
    baseline = observe('agave', rows)
    assert baseline == {members: sorted(map(str, top)), order: list(map(str, top))}
    assert observe('surfpool', rows) == baseline
    swapped = rows[:1] + rows[:0:-1]
    other = next(a for a in accounts if a not in top)
    replaced = rows[:-1] + [dict(rows[-1], address=str(other))]
    for changed, paths in [(swapped, {order}), (replaced, {members, order})]:
        diffs = list(p.diff(baseline, observe('surfpool', changed)))
        assert {d[0].split('[')[0] for d in diffs} == paths
        assert all(p.number(name, d) is None for d in diffs)
        expect_failure('agave', changed, 'Agave getTokenLargestAccounts rank')
    for side_name in ('agave', 'surfpool'):
        expect_failure(side_name, rows[:-1], '20 distinct accounts')
        expect_failure(side_name, rows[:-1] + [rows[1]], '20 distinct accounts')
        expect_failure(side_name, rows[:-1] + [dict(rows[-1], amount='101')], 'unexpected account or balance')
    return offline.count, 0, result.logs(), [], [mint, *accounts, *owners], baseline


def check(name):
    if name == 'tokens_largest_tie':
        first = check_largest_tie(name, 0)
        assert first == check_largest_tie(name, 7)
        return first
    action = name.removeprefix('tokens_')
    programs = [p.TOKEN, p.T22] if action in BOTH else [p.T22 if action.startswith('22_') or action in EXT else p.TOKEN]
    action = action.removeprefix('22_')
    first = Offline(name, action, programs, 0).run(name, action)
    second = Offline(name, action, programs, 7).run(name, action)
    if action in SCANS:
        differences = list(p.diff(first[-1], second[-1]))
        assert len(differences) == 12 and all(path.startswith('order ') for path, _, _ in differences), differences
        assert first[:-1] == second[:-1]
    else:
        assert first == second, name
    return first


def main():
    names = [n for n in p.CASES if n.startswith('tokens_')]
    assert set(names) == {'tokens_' + n for n in BOTH | SPLIT | EXT | {'largest_tie'}} | {'tokens_22_' + n for n in SPLIT}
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
    print('Self-check: NEW on either side for amount, withheldAmount type and inner instruction type (6/6).')
    print(f'{len(names)} cases, {len(names) - failed} successful, {failed} expected failures, two rent and epoch settings.')
    print(f'Per setting: {outer} setup and test instructions, {inner} inner instructions. All checks passed.')


if __name__ == '__main__':
    main()
