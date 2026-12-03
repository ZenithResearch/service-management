"""Generate synthetic owner-validated map example; no Matrix/native production dispatch."""
from copy import deepcopy
import json
from pathlib import Path
from service_management.contracts import canonical
from service_management.read_client import ReadClient
from test_execution_maps import ExecutionMapTests


def generate(path):
    fixture=ExecutionMapTests();fixture.setUp()
    try:
        content,released=fixture.prepare()
        empty=fixture.read('case.execution-map.list',{'plan_ref':released['plan_ref'],'limit':1,'cursor':None})
        command=fixture.v2('case.execution-map.publish',{'request_version':4,'content':content},id='publish-map-fixture')
        result=fixture.service.execute_v2(canonical(command).encode());reference=result['artifact_ref']
        fixture.read('case.execution-map.inspect',{'map_ref':reference})
        query={'schema':'service.query.v2','request_id':'inspect-map-fixture','operation':'case.execution-map.inspect','expected_store':command['expected_store'],'resource':command['resource'],'payload':{'map_ref':reference}}
        observation=ReadClient(lambda route,body,evidence:fixture.service.query_v2(body,evidence)).query(query)
        second=fixture.publish({**deepcopy(content),'map_id':'map-second-fixture'})['artifact_ref']
        first_page=fixture.read('case.execution-map.list',{'plan_ref':released['plan_ref'],'limit':1,'cursor':None})
        second_page=fixture.read('case.execution-map.list',{'plan_ref':released['plan_ref'],'limit':1,'cursor':first_page['next_cursor']})
        documents={};pending=[reference,second]
        def references(value):
            if isinstance(value,dict):
                if value.get('schema')=='service.object-ref.v1':pending.append(value)
                else:
                    for child in value.values():references(child)
            elif isinstance(value,list):
                for child in value:references(child)
        while pending:
            ref=pending.pop();key=ref['sha256']
            if key in documents:continue
            doc=fixture.store.transact(lambda tx:fixture.repo.read_ref(tx._connection,ref))
            documents[key]={'ref':ref,'document':doc};references(doc)
        value={'provenance':{'kind':'synthetic-disposable-owner-fixture','production_authority_qualified':False,'runtime_graph':'explicit synthetic authenticated port fixture','matrix_dispatch':False,'note':'Person and Agent responsibility is retained; mechanical mapping is not review acceptance. No live data, authority or stores.'},
               'command':command,'result':result,'query':query,'observation':observation,'list_examples':{'empty':empty,'first_page':first_page,'second_page':second_page},'objects':list(documents.values())}
        Path(path).write_text(json.dumps(value,indent=2)+'\n')
    finally:fixture.doCleanups()

if __name__=='__main__':
    import sys
    generate(sys.argv[1])
