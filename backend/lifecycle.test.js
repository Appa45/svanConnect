const test=require('node:test');
const assert=require('node:assert/strict');
const createApp=require('./server').createApp;
test('account, moderation, privacy, discovery and feedback lifecycle',async t=>{
  const admin='a'.repeat(40);
  const photos=new Map();
  let offline=false;
  const cloud=require('./cloudinary')({
    CLOUDINARY_CLOUD_NAME:'test',CLOUDINARY_API_KEY:'key',CLOUDINARY_API_SECRET:'secret'
  },async(url,options)=>{
    if(offline)throw Error('Offline');
    if(options.method==='POST'){
      const form=options.body,id=form.get('public_id');
      assert.equal(form.get('type'),'authenticated');
      assert.equal(form.get('signature').length,64);
      if(url.endsWith('destroy')){
        photos.delete(id);
        return Response.json({result:'ok'});
      }
      photos.set(id,await form.get('file').arrayBuffer());
      return Response.json({public_id:id,format:'png'});
    }
    const id=new URL(url).pathname.split('--/')[1].replace('.png','');
    return new Response(photos.get(id),{headers:{'content-type':'image/png'}});
  },async id=>({public_id:id,type:'authenticated',resource_type:'image',format:'png',version:1,bytes:100}));
  const app=await createApp(uri,admin,cloud);
  const server=app.listen(0,'127.0.0.1');
  await require('node:events').once(server,'listening');
  t.after(async()=>{server.close();await app.locals.client.close()});
  async function call(method,path,token,body,status=200){
    const raw=Buffer.isBuffer(body);
    const res=await fetch('http://127.0.0.1:'+server.address().port+'/api/'+path,{
      method,headers:{Authorization:'Bearer '+(token||''),'Content-Type':raw?(path==='auth/me/photo'?'application/octet-stream':'image/png'):'application/json'},
      body:raw?body:JSON.stringify(body)
    });
    const value=await res.text();
    assert.equal(res.status,status,path+' '+res.status+' '+(res.ok?'':value));
    return value && JSON.parse(value);
  }
  assert.equal((await call('GET','health',null)).businessImageUploads,true);
  const user={name:'Demo',email:'demo@example.org',password:'password1',confirm:'password1',pin:'500001',
    mobile:'9876543210',role:'user',city:'Hyderabad',area:'Central',terms:'yes'};
  await call('POST','auth/register',null,{...user,role:'admin'},400);
  const u=(await call('POST','auth/register',null,user,201)).token;
  await call('PATCH','auth/me',u,{role:'admin'},400);
  await call('PATCH','auth/me',u,{pin:'12'},400);
  await call('PATCH','auth/me',u,{area:'Madhapur'});
  assert.equal((await call('GET','auth/me',u)).area,'Madhapur');
  await call('POST','auth/register',null,user,409);
  await call('POST','auth/login',null,{...user,password:'wrongpass'},401);
  await call('POST','auth/login',null,user);
  const p=await call('POST','auth/register',null,{...user,role:'provider',email:'shop@example.org',
    mobile:'9988776655',whatsapp:'9988776655',business:'Cool Water',category:'Water',description:'Water cans',
    address:'Hyderabad',locations:'Central',hours:'9-5',pricing:'50'},201);
  const path='providers/'+p.user.id;
  await require('./create-admin')(app.locals.db,'reviewer@example.org','test-reviewer-password');
  const reviewer=await call('POST','auth/login',null,{email:'reviewer@example.org',password:'test-reviewer-password'});
  const queue=await call('GET','admin/providers',reviewer.token);
  assert.equal(queue[0].id,p.user.id);
  assert.equal(queue[0].status,'pending');
  await call('GET','admin/providers',u,undefined,403);
  await call('PATCH','auth/me',p.token,{name:'Other'},403);
  const approve=token=>call('PATCH','admin/'+path,token,{status:'approved'},token===u?403:200);
  await approve(u);
  await call('PATCH','admin/'+path,admin,{status:'approved'},409);
  await call('GET',path,u,undefined,404);
  const png=Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jRZkAAAAASUVORK5CYII=','base64');
  await call('PUT','auth/me/photo',u,Buffer.from('%PDF-1.5'),415);
  await call('PUT','auth/me/photo',u,Buffer.from('not a photo'),415);
  const avatar=await call('PUT','auth/me/photo',u,png,201);
  offline=true;
  await call('PUT','auth/me/photo',u,png,502);
  offline=false;
  assert.equal((await call('GET','auth/me/photo',u)).id,avatar.id);
  await call('GET','files/'+avatar.id,p.token,undefined,404);
  const bytes=await fetch('http://127.0.0.1:'+server.address().port+'/api/files/'+avatar.id,{headers:{Authorization:'Bearer '+u}});
  assert.deepEqual(Buffer.from(await bytes.arrayBuffer()),png);
  await call('PUT','auth/me/photo',u,png,201);
  await call('GET','files/'+avatar.id,u,undefined,404);
  await call('DELETE','auth/me/photo',u,undefined,204);
  assert.equal(photos.size,0);
  const signed=await call('POST','auth/me/photo/signature',u);
  assert.equal(signed.fields.type,'authenticated');
  assert.ok(signed.fields.signature);
  assert.equal(signed.fields.api_secret,undefined);
  const confirmation={publicId:signed.fields.public_id};
  await call('PATCH','auth/me/photo',p.token,confirmation,403);
  const confirmed=await call('PATCH','auth/me/photo',u,confirmation,201);
  assert.equal((await call('GET','auth/me',u)).avatarId,confirmed.id);
  await call('PATCH','auth/me/photo',u,confirmation,403);
  await call('DELETE','auth/me/photo',u,undefined,204);
  const business=await call('POST','provider/files/image/signature',p.token);
  const payload={publicId:business.fields.public_id};
  await call('PATCH','auth/me/photo',p.token,payload,403);
  await call('POST','provider/files/image/signature',u,undefined,403);
  const image=await call('PATCH','provider/files/image',p.token,payload,201);
  assert.equal(image.kind,'image');
  await call('GET','files/'+image.id,u,undefined,404);
  offline=true;
  const pdf=Buffer.from('%PDF-1.4\n%%EOF');
  const privateFile=await fetch('http://127.0.0.1:'+server.address().port+'/api/provider/files/document',{
    method:'POST',headers:{Authorization:'Bearer '+p.token,'Content-Type':'text/plain'},body:pdf.toString('base64')
  });
  assert.equal(privateFile.status,201);
  const saved=await privateFile.json();
  const link='http://127.0.0.1:'+server.address().port+'/api/files/'+saved.id;
  const download=await fetch(link,{headers:{Authorization:'Bearer '+p.token}});
  assert.deepEqual(Buffer.from(await download.arrayBuffer()),pdf);
  offline=false;
  const doc=await call('POST','provider/files/document',p.token,png,201);
  await approve(admin);
  await call('GET','files/'+saved.id,u,undefined,404);
  const service={name:'Refill',description:'Container refill',pricing:'30',imageId:image.id};
  await call('POST','provider/services',u,service,403);
  await call('POST','provider/services',p.token,{...service,imageId:doc.id},400);
  await call('POST','provider/services',p.token,service,201);
  await call('GET',path,u,undefined,404);
  await approve(admin);
  assert.equal((await call('GET','providers?q=refill',u))[0].services[0].imageId,image.id);
  const first=(await call('GET',path,u)).services[0];
  assert.equal(first.available,true);
  const toggle='provider/services/'+first.id+'/availability';
  await call('PATCH',toggle,u,{available:false},403);
  await call('PATCH',toggle,p.token,{available:'false'},400);
  await call('PATCH','provider/services/9999/availability',p.token,{available:false},404);
  const paused=await call('PATCH',toggle,p.token,{available:false});
  assert.equal(paused.status,'approved');
  assert.equal((await call('GET','providers?q=refill',u))[0].services[0].available,false);
  assert.equal((await call('GET',path,u)).available,false);
  await call('PATCH',toggle,p.token,{available:true});
  await call('PATCH','provider/availability',p.token,{available:false});
  assert.equal((await call('GET',path,u)).services[0].available,false);
  await call('PATCH','provider/availability',p.token,{available:true});
  assert.equal((await call('GET',path,u)).services[0].available,true);
  for (const sort of ['price','rating']) {
    assert.equal((await call('GET','providers?sort='+sort,u))[0].id,p.user.id);
  }
  await call('GET','files/'+doc.id,u,undefined,404);
  const list=await call('GET','providers?q=cool&location=central&category=water&pin=500001',u);
  assert.equal(list.length,1);
  assert.equal(list[0].email,undefined);
  for(const rating of [4,5]){
    const result=await call('PUT',path+'/reviews',u,{rating,feedback:'Good'});
    assert.equal(result.reviewCount,1);
    assert.equal(result.rating,rating);
  }
  const c=await call('POST',path+'/complaints',u,{message:'Extra fee'},201);
  await call('PATCH','admin/complaints/'+c.id,admin,{status:'resolved'});
  assert.equal((await call('GET','complaints',u))[0].status,'resolved');
  await call('PATCH','provider/profile',p.token,{pricing:'60'});
  assert.deepEqual(await call('GET','providers',u),[]);
  await call('POST','auth/logout',u,undefined,204);
  await call('GET','auth/me',u,undefined,401);
  await call('DELETE','auth/me',p.token,undefined,204);
  assert.equal(photos.size,0);
});

test('missing Cloudinary credentials fail before sending any photo',async()=>{
  const cloud=require('./cloudinary')({},()=>assert.fail('Unexpected network request'));
  await assert.rejects(cloud.upload(Buffer.from('test'),'image/png','avatar'),{status:503});
});

test('one admin can sign in, restore, moderate and log out',async t=>{
  const app=await createApp(uri);
  const db=app.locals.db;
  const seed=require('./create-admin');
  const email='admin@svanconnect.local',password='test-only-password';
  await seed(db,email,password);
  await assert.rejects(seed(db,'second@example.org',password),{code:11000});
  const server=app.listen(0,'127.0.0.1');
  await require('node:events').once(server,'listening');
  t.after(async()=>{server.close();await app.locals.client.close()});
  const url='http://127.0.0.1:'+server.address().port+'/api';
  const login=pass=>fetch(url+'/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email,password:pass})});
  assert.equal((await login('incorrect')).status,401);
  const {user,token}=await (await login(password)).json();
  assert.equal(user.role,'admin');
  const call=(path,method='GET')=>fetch(url+path,{method,headers:{Authorization:'Bearer '+token}});
  assert.equal((await call('/auth/me')).status,200);
  assert.equal((await call('/admin/providers')).status,200);
  assert.equal((await call('/admin/complaints')).status,200);
  assert.equal((await call('/auth/me','DELETE')).status,403);
  assert.equal((await call('/auth/logout','POST')).status,204);
  assert.equal((await call('/admin/providers')).status,401);
});

test('nearby by saved area or PIN, explicit place overrides, and global search',async t=>{
  const app=await createApp(uri);
  const db=app.locals.db;
  const server=app.listen(0,'127.0.0.1');
  await require('node:events').once(server,'listening');
  t.after(async()=>{server.close();await app.locals.client.close()});
  const api='http://127.0.0.1:'+server.address().port+'/api';
  const user={name:'Test',role:'user',email:'near@example.org',mobile:'9876543210',password:'password1',
    confirm:'password1',terms:'yes',city:'Hyderabad',area:'Hyderabad',pin:'500047'};
  const login=await fetch(api+'/auth/register',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(user)});
  const {token}=await login.json();
  const headers={Authorization:'Bearer '+token,'Content-Type':'application/json'};
  let next=100;
  for(const [business,address,locations,pin,status='approved'] of [
    ['Auto','Malkajgiri','Malkajgiri','500047'],
    ['Cab','Road 7, Madhapur, Hyderabad','Madhapur, Jubilee Hills','500081'],
    ['Water','Kondapur, Hyderabad','Kondapur; Gachibowli','500084'],
    ['City cab','Indiranagar, Bengaluru','Indiranagar','560038'],
    ['Hidden','Malkajgiri','Madhapur','500047','pending']
  ])await db.collection('accounts').insertOne({id:++next,email:next+'@example.org',role:'provider',profile:{business,address,locations,pin,category:'Transport',description:'Local'},status});
  async function find(q,expected){
    const response=await fetch(api+'/providers?'+q,{headers});
    assert.equal(response.status,200);
    assert.deepEqual((await response.json()).map(r=>r.business).sort(),expected.sort(),q);
  }
  await find('nearby=true',['Auto']);
  await find('nearby=true&q=Cab',[]);
  await find('q=Cab',['Cab','City cab']);
  await find('nearby=true&location=560038',['City cab']);
  await find('location=Hyderabad',['Cab','Water']);
  await find('location=JUBILEE%20%20hills',['Cab']);
  await find('location=Madhapur,Hyderabad',['Cab']);
  await find('location=Kondapur',['Water']);
  await find('location=Gachibowli',['Water']);
  await find('location=Indiranagar',['City cab']);
  await find('location=Nagar',[]);
  await find('location=Chennai',[]);
  await find('location=Malkajgiri',['Auto']);
  const changed=await fetch(api+'/auth/me',{method:'PATCH',headers,body:JSON.stringify({area:'Madhapur',pin:'500099'})});
  assert.equal(changed.status,200);
  await find('nearby=true',['Cab']);
  await find('nearby=true&location=Kondapur',['Water']);
});

const {MongoClient}=require('mongodb');
const {spawn}=require('node:child_process');
const fs=require('node:fs');
const path=require('node:path');
const dir=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'svan-test-'));
const port=35000+Math.floor(Math.random()*10000);
const host='127.0.0.1:'+port;
const uri='mongodb://'+host+'/?directConnection=true';
let child,client;
test.before(async()=>{
 child=spawn(process.env.MONGOD||'mongod',['--dbpath',dir,'--port',String(port),'--bind_ip','127.0.0.1','--replSet','sandbox','--logpath',path.join(dir,'server.log')],{windowsHide:true});
 child.on('error',e=>console.error(e.message));
 client=new MongoClient(uri,{serverSelectionTimeoutMS:8000});
 await client.connect();
 if(child.exitCode!==null||!(await client.db('admin').command({getCmdLineOpts:1})).argv.includes(dir))throw Error('Unexpected Mongo instance');
 await client.db('admin').command({replSetInitiate:{_id:'sandbox',members:[{_id:0,host}]}});
 for(let i=0;i<100;i++){
   if((await client.db('admin').command({hello:1})).isWritablePrimary)return;
   await new Promise(resolve=>setTimeout(resolve,100));
 }
 throw Error('Replica set unavailable');
});
test.beforeEach(async()=>{await client.db('svanconnect').dropDatabase()});
test.after(async()=>{
 await client.close();
 if(child.pid&&child.exitCode===null){
   const exit=require('node:events').once(child,'exit');
   child.kill(); await exit;
 }
 fs.rmSync(dir,{recursive:true,force:true,maxRetries:3});
});
