"""Explicit bounded continuation of previously admitted conditional decisions.

This is not a scheduler or business approver. It submits only the deterministic
advance intent already bounded by the stored decision; current native Service
and Runtime receivers independently authorize every attempt.
"""
import json
from .contracts import canonical
from .errors import ServiceError
from . import guarded_storage as gs


class ReplacementContinuation:
    def __init__(self,service,authority):
        if not callable(authority):raise ValueError('explicit current Service authority required')
        self.service,self.authority=service,authority

    def pending(self,*,after='',limit=100):
        if type(limit) is not int or not 1<=limit<=100:raise ValueError('bounded batch required')
        def read(tx):
            c=tx._connection
            if not gs.exists(c,'owner_replacement_intents'):return []
            cases=getattr(self.authority,'case_ids',None)
            base="SELECT id FROM owner_replacement_intents WHERE id>? AND state NOT IN ('released','expired','invalidated','needs_disposition','cancellation_conflict','blocked_carry')"
            clause=(' AND case_id IN ('+','.join('?' for _ in cases)+')') if cases is not None else ''
            rows=c.execute(base+clause+' ORDER BY id LIMIT ?',(after,*(cases or ()),limit)).fetchall()
            return [gs.read_record(c,'owner_replacement_intents',row[0]) for row in rows]
        return self.service.storage.transact(read)

    def reconcile(self,intent_id):
        def prepare(tx):
            c=tx._connection;metadata=self.service.storage.identity.guard(c,required=True)
            self.service.require_guarded_store(metadata)
            value=gs.read_record(c,'owner_replacement_intents',intent_id)
            if value is None:raise ServiceError('not_found')
            if value['state'] in gs.TERMINAL_INTENTS or value['state']=='cancellation_conflict':raise ServiceError('invalid_transition')
            pending=value.get('pending_advance')
            version=pending['original_version'] if pending else value['version']
            request_id=pending['request_id'] if pending else 'advance-'+gs.digest({'intent_id':intent_id,'version':version})[:48]
            command={'schema':'service.command.v2','request_id':request_id,'operation':'case.plan.replacement.advance',
                'expected_store':{'store_id':metadata.store_id,'dataset_epoch':metadata.dataset_epoch},
                'resource':{'kind':'Case','id':value['case_id']},'expected_version':value['case_version'],
                'payload':{'intent_id':intent_id,'intent_version':version}}
            from .guarded_contracts import GuardedCommand
            if pending and GuardedCommand.parse(canonical(command).encode()).digest!=pending['digest']:raise ServiceError('storage_unavailable')
            # Parsing below preserves command digest; the business decision and
            # remote command IDs remain in the immutable owner intent.
            return command,pending is not None
        command,recover=self.service.storage.transact(prepare)
        provider=getattr(self.authority,'resume',None) if recover else self.authority
        if not callable(provider):raise ServiceError('handoff_unresolved')
        evidence=provider(json.loads(canonical(command)))
        if type(evidence) is not bytes:raise ServiceError('forbidden')
        return self.service.execute_v2(canonical(command).encode(),evidence)
