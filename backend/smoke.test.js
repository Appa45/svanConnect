const test=require('node:test');
const assert=require('node:assert/strict');
const createApp=require('./server').createApp;
const {MongoClient}=require('mongodb');
test('rejects placeholder URI',async()=>{
  await assert.rejects(createApp('mongodb+srv://user:<db_password>@example.org'),/MONGODB_URI/);
});
test('API startup and auth with stub storage',async t=>{
  const rows={};
  const db={command:async()=>({ok:1}),collection(name){
    const data=rows[name]??=[];
    return {createIndex:async()=>{},find:()=>({limit(){return this},sort(){return this},toArray:async()=>[]}),
      findOneAndUpdate:async()=>({value:1}),insertOne:async doc=>data.push(doc),
      findOne:async query=>data.find(row=>Object.entries(query).every(([k,v])=>v?.$gt?row[k]>v.$gt:row[k]===v))};
  }};
  t.mock.method(MongoClient.prototype,'connect',async()=>{});
  t.mock.method(MongoClient.prototype,'db',()=>db);
  const app=await createApp('mongodb://localhost');
  const server=app.listen(0,'127.0.0.1');
  t.after(async()=>{server.close();await app.locals.client.close()});
  await require('node:events').once(server,'listening');
  const base='http://127.0.0.1:'+server.address().port+'/api/auth/';
  const body={email:'test@example.org',password:'test-only123',confirm:'test-only123',mobile:'9876543210',role:'user',terms:'yes',name:'Test',city:'Hyderabad',area:'Madhapur',pin:'500081'};
  for(const path of ['register','login']){
    const r=await fetch(base+path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    assert.equal(r.status,path==='register'?201:200);
    const {token}=await r.json();
    const me=await fetch(base+'me',{headers:{Authorization:'Bearer '+token}});
    assert.equal((await me.json()).email,body.email);
  }
  assert.equal(rows.accounts[0].password,undefined);
});
