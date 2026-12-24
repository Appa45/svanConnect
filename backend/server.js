const cloudinary = require('./cloudinary');
const express = require('express');
const {rateLimit} = require('express-rate-limit');
const {MongoClient}=require('mongodb');
const {z} = require('zod');
const crypto = require('node:crypto');
const derive = require('node:util').promisify(crypto.scrypt);
const random = () => crypto.randomBytes(32).toString('hex');
const digest = value => crypto.createHash('sha256').update(value).digest('hex');
function normalizePlace(value){
  return String(value||'').normalize('NFKC').toLowerCase()
    .replace(/[^\p{L}\p{M}\p{N}]+/gu,' ').trim();
}
function matchesPlace(address,locations,pin,place){
  if(!place)return 1;
  const parts=[address,...String(locations||'').split(/[,;|/\n]/)]
    .map(value=>' '+normalizePlace(value)+' ');
  const terms=place.split(',').map(normalizePlace).filter(Boolean);
  return Number(terms.length>0&&terms.every(term=>
    /^\d{6}$/.test(term)?term===pin:parts.some(part=>part.includes(' '+term+' '))));
}
const text = z.string().trim().min(2).max(500);
const phone = z.string().regex(/^[6-9]\d{9}$/);
const credentials = z.object({
  email: z.string().trim().email().max(254).toLowerCase(),
  password: z.string().min(8).max(100)
});
const basic = credentials.extend({
  name:text, mobile:phone, pin:z.string().regex(/^[1-9]\d{5}$/),
  terms:z.literal('yes'), confirm:z.string()
});
const listing = z.object({
  business:text, whatsapp:phone, category:text, description:text,
  address:text, locations:text, hours:text, pricing:text
});
const registration = z.discriminatedUnion('role',[
  basic.extend({role:z.literal('user'),city:text,area:text}),
  basic.merge(listing).extend({role:z.literal('provider')})
]).refine(v=>v.password===v.confirm,'Passwords must match');
function check(ok,status,message){
  if(!ok) throw Object.assign(new Error(message),{status});
}

async function createApp(uri=process.env.MONGODB_URI,adminKey=process.env.ADMIN_KEY,cloud=cloudinary()){
  if(!uri||uri.includes('<'))throw Error('Set MONGODB_URI');
  const client=new MongoClient(uri,{promoteBuffers:true,serverSelectionTimeoutMS:10000});
  const db=client.db('svanconnect');
  const [users,sessions,files,offers,reviews,tickets,uploads,trash]=
    ['accounts','sessions','files','services','reviews','complaints','pending_photos','deletions'].map(name=>db.collection(name));
  try{
    await client.connect();
    await db.command({ping:1});
    for(const c of [users,files,offers,tickets])await c.createIndex({id:1},{unique:true});
    await users.createIndex({role:1},{unique:true,partialFilterExpression:{role:'admin'}});
    await users.createIndex({email:1},{unique:true});
    await users.createIndex({mobile:1},{unique:true,partialFilterExpression:{mobile:{$type:'string'}}});
    await users.createIndex({role:1,status:1,id:-1});
    await sessions.createIndex({expires:1},{expireAfterSeconds:0});
    await reviews.createIndex({provider:1,author:1},{unique:true});
    await files.createIndex({provider:1,kind:1});
    await offers.createIndex({provider:1,id:-1});
  }catch(e){await client.close();throw e}
  const nextId=async name=>(await db.collection('counters').findOneAndUpdate(
    {_id:name},{$inc:{value:1}},{upsert:true,returnDocument:'after'})).value;
  const account=id=>users.findOne({id:Number(id)});
  const assets=provider=>files.find({provider,kind:{$ne:'avatar'}},{projection:{_id:0,id:1,kind:1,mime:1}}).toArray();
  const services=provider=>offers.find({provider},{projection:{_id:0,provider:0}}).sort({id:-1}).toArray();
  const avatar=async provider=>(await files.findOne({provider,kind:'avatar'}))?.id??null;
  const discard=(_id,session)=>trash.updateOne({_id},{$setOnInsert:{queued:new Date()}},{upsert:true,session});
  async function removeFiles(filter,session){
    for(const f of await files.find(filter,{session}).toArray()){
      if(f.remote)await discard(f.remote.id,session);
      await offers.updateMany({imageId:f.id},{$set:{imageId:null}},{session});
    }
    return (await files.deleteMany(filter,{session})).deletedCount;
  }
  const transaction=fn=>client.withSession(session=>session.withTransaction(()=>fn(session)));
  async function cleanup(){
    for(const u of await uploads.find({expires:{$lte:Date.now()}}).limit(20).toArray()){
      await transaction(async session=>{
        if((await uploads.deleteOne({_id:u._id},{session})).deletedCount)await discard(u._id,session);
      });
    }
    for(const {_id} of await trash.find().limit(20).toArray()){
      await cloud.destroy(_id);
      await trash.deleteOne({_id});
    }
  }
  const queueCleanup=()=>cleanup().catch(()=>console.warn('Cloudinary cleanup deferred'));
  if(!process.argv.includes('--check'))await queueCleanup();

  async function self({id,email,mobile,role,profile,status}){
    const fields=profile;
    return {id,email,mobile,role,status,available:true,...fields,name:fields.business||fields.name,
      contactName:fields.name,files:(await assets(id)),avatarId:await avatar(id),services:(await services(id))};
  }
  async function issue(res,row){
    const token=random(), expires=Date.now()+(row.role==='admin'?3600000:7*86400000);

    await sessions.insertOne({_id:digest(token),account:row.id,expires:new Date(expires)});
    res.json({token,expires,user:await self(row)});
  }
  const app=express(), api=express.Router();
  app.locals.db=db;app.locals.client=client;
  app.disable('x-powered-by');
  app.use('/api',api);
  api.use(async(req,res,next)=>{res.set('Cache-Control','no-store');next()});
  api.get('/health',async(req,res)=>res.json({ok:true,service:'svanconnect',businessImageUploads:true,adminLogin:true}));
  api.use('/auth',rateLimit({windowMs:60000,limit:30,message:{message:'Try again later'}}));
  api.use(express.json({limit:'32kb'}));
  api.post('/auth/register',async(req,res)=>{
    const {email,password,confirm,terms,role,mobile,...profile}=registration.parse(req.body);
    const salt=random(), hash=(await derive(password,salt,64)).toString('hex');
    const id=await nextId('accounts');
    await users.insertOne({id,email,mobile,salt,hash,role,profile,status:role==='provider'?'pending':'active'});
    await issue(res.status(201),await account(id));

  });
  api.post('/auth/login',async(req,res)=>{
    const {email,password}=credentials.parse(req.body);
    const row=await users.findOne({email});
    const key=await derive(password,row?.salt||random(),64);
    check(row && crypto.timingSafeEqual(key,Buffer.from(row.hash,'hex')),401,'Invalid credentials');
    await issue(res,row);
  });
  api.use(async(req,res,next)=>{
    const bearer=/^Bearer (\S+)$/i.exec(req.get('authorization')||'')?.[1];
    check(bearer,401,'Sign in required');
    req.token=digest(bearer);
    if(adminKey && adminKey.length>=32 && crypto.timingSafeEqual(Buffer.from(req.token),Buffer.from(digest(adminKey)))){
      req.admin=true;
    } else {
      const login=await sessions.findOne({_id:req.token,expires:{$gt:new Date()}});
      req.user=login && await account(login.account);
      check(req.user,401,'Session expired or invalid');
      req.admin=req.user.role==='admin';
    }
    next();
  });
  api.get('/files/:id',async(req,res)=>{
    const f=await files.findOne({id:Number(req.params.id)});
    if(f)f.status=(await account(f.provider))?.status;
    check(f && (req.admin || f.provider===req.user.id || (f.kind==='image' && f.status==='approved')),404,'File unavailable');
    const remote=f?.remote;
    const data=remote?await cloud.read(remote.id,remote.format):Buffer.from(f.data);
    res.set('X-Content-Type-Options','nosniff').type(f.mime).send(data);
  });
  api.use('/admin',async(req,res,next)=>{check(req.admin,403,'Admin only');next()});
  api.get('/admin/providers',async(req,res)=>{
    const rows=await users.find({role:'provider'}).sort({id:-1}).toArray();
    rows.sort((a,b)=>Number(b.status==='pending')-Number(a.status==='pending'));
    res.json(await Promise.all(rows.map(self)));
  });
  api.patch('/admin/providers/:id',async(req,res)=>{
    const {status}=z.object({status:z.enum(['approved','rejected','suspended'])}).parse(req.body);
    const p=await account(req.params.id);
    check(p?.role==='provider',404,'Provider not found');
    if(status==='approved'){
      const kinds=new Set((await assets(p.id)).map(f=>f.kind));
      check(kinds.has('document') && kinds.has('image'),409,'Upload an image and verification document first');
    }
    await users.updateOne({id:p.id},{$set:{status}});
    res.json(await self(await account(p.id)));
  });
  api.get('/admin/complaints',async(req,res)=>res.json(await tickets.find({},{projection:{_id:0}}).sort({id:-1}).toArray()));
  api.patch('/admin/complaints/:id',async(req,res)=>{
    const {status}=z.object({status:z.enum(['open','investigating','resolved','dismissed'])}).parse(req.body);
    check((await tickets.updateOne({id:Number(req.params.id)},{$set:{status}})).matchedCount,404,'Complaint not found');
    res.json({status});
  });
  api.use(async(req,res,next)=>{check(req.user,403,'App account required');next()});
  api.get('/auth/me',async(req,res)=>res.json(await self(req.user)));
  api.post('/auth/logout',async(req,res)=>{
    await sessions.deleteOne({_id:req.token});
    res.sendStatus(204);
  });
  api.use(async(req,res,next)=>{check(!req.admin,403,'Use the admin dashboard');next()});
  const signPhoto=kind=>async(req,res)=>{
    if(kind==='image')check((await assets(req.user.id)).filter(f=>f.kind==='image').length<6,409,'Six business photos allowed');
    const signed=cloud.signPhoto(kind);
    await uploads.insertOne({_id:signed.fields.public_id,owner:req.user.id,expires:Date.now()+3600000});
    res.json(signed);
  };
  const confirmPhoto=kind=>async(req,res)=>{
    const {publicId}=z.object({publicId:text}).strict().parse(req.body);
    const owner=req.user.id;
    check(publicId.startsWith('svanconnect/'+kind+'/') && await uploads.findOne({_id:publicId,owner,expires:{$gt:Date.now()}}),
      403,'Photo upload expired or belongs to another account.');
    const remote=await cloud.verifyPhoto(publicId);
    check((await uploads.deleteOne({_id:publicId,owner,expires:{$gt:Date.now()}})).deletedCount,409,'Photo already confirmed.');
    const mime=remote.format==='jpg'?'image/jpeg':'image/'+remote.format;
    await persistFile(res,owner,kind,mime,null,remote);
  };
  const photoLimit=rateLimit({windowMs:60000,limit:20,message:{message:'Too many uploads. Wait one minute and retry.'}});
  api.post('/auth/me/photo/signature',photoLimit,signPhoto('avatar'));
  api.patch('/auth/me/photo',confirmPhoto('avatar'));
  api.get('/auth/me/photo',async(req,res)=>{
    const id=await avatar(req.user.id);
    check(id,404,'No profile photo');
    res.json({id,url:'/api/files/'+id});
  });
  api.delete('/auth/me/photo',async(req,res)=>{
    await transaction(session=>removeFiles({provider:req.user.id,kind:'avatar'},session));
    await queueCleanup();
    res.sendStatus(204);
  });
  api.patch('/auth/me',async(req,res)=>{
    const user=req.user;
    check(user.role==='user',403,'Use the provider profile endpoint');
    const edits=z.object({name:text,city:text,area:text,pin:basic.shape.pin})
      .partial().strict().parse(req.body);
    check(Object.keys(edits).length,400,'Include profile changes');
    await users.updateOne({id:user.id},{$set:{profile:{...user.profile,...edits}}});

    res.json(await self(await account(user.id)));
  });
  api.delete('/auth/me',async(req,res)=>{
    const id=req.user.id;
    await transaction(async session=>{
      await users.deleteOne({id},{session});
      await sessions.deleteMany({account:id},{session});
      await removeFiles({provider:id},session);
      await offers.deleteMany({provider:id},{session});
      await reviews.deleteMany({$or:[{author:id},{provider:id}]},{session});
      for(const field of ['author','provider'])await tickets.updateMany({[field]:id},{$set:{[field]:null}},{session});
    });
    await queueCleanup();
    res.sendStatus(204);
  });
  api.use('/provider',async(req,res,next)=>{
    check(req.user.role==='provider' && req.user.status!=='suspended',403,'Provider access required');
    next();
  });
  async function pending(id){
    await users.updateOne({id,status:{$ne:'suspended'}},{$set:{status:'pending'}});
  }
  api.patch('/provider/profile',async(req,res)=>{
    const fields=listing.partial().strict().parse(req.body);
    check(Object.keys(fields).length,400,'Include listing changes');
    const p=req.user;
    await users.updateOne({id:p.id,status:{$ne:'suspended'}},{$set:{profile:{...p.profile,...fields},status:'pending'}});
    res.json(await self(await account(p.id)));
  });
  api.get('/provider/services',async(req,res)=>res.json((await services(req.user.id))));
  const availability=z.object({available:z.boolean()}).strict();
  api.patch('/provider/availability',async(req,res)=>{
    const {available}=availability.parse(req.body);
    await users.updateOne({id:req.user.id},{$set:{'profile.available':available}});
    res.json(await self(await account(req.user.id)));
  });
  api.patch('/provider/services/:id/availability',async(req,res)=>{
    const {available}=availability.parse(req.body);
    const result=await offers.updateOne({id:Number(req.params.id),provider:req.user.id},{$set:{available}});
    check(result.matchedCount,404,'Service not found');
    res.json(await self(await account(req.user.id)));
  });
  api.post('/provider/services',async(req,res)=>{
    const id=req.user.id;
    const {name,description,pricing,imageId}=z.object({
      name:text,description:text,pricing:text,imageId:z.number().int().positive().nullable().default(null)
    }).strict().parse(req.body);
    if(imageId)check((await assets(id)).some(f=>f.kind==='image'&&f.id===imageId),400,'Select your own service image');
    check((await services(id)).length<30,409,'Maximum 30 services');
    await pending(id);
    const serviceId=await nextId('services');
    await offers.insertOne({id:serviceId,provider:id,name,description,pricing,imageId,available:true});
    res.status(201).json({id:serviceId,name,description,pricing,imageId,available:true});
  });
  api.delete('/provider/services/:id',async(req,res)=>{
    check((await offers.deleteOne({id:Number(req.params.id),provider:req.user.id})).deletedCount,404,'Service unavailable');
    await pending(req.user.id);
    res.sendStatus(204);
  });
  const formats={'image/jpeg':'ffd8ff','image/png':'89504e470d0a1a0a','application/pdf':'255044462d'};
  const raw=express.raw({type:[...Object.keys(formats),'application/octet-stream'],limit:'5mb'});
  api.post('/provider/files/image/signature',photoLimit,signPhoto('image'));
  api.patch('/provider/files/image',confirmPhoto('image'));
  api.post('/provider/files/document',express.text({type:'text/plain',limit:'7mb'}),async(req,res,next)=>{
    if(!req.is('text/plain'))return next();
    const encoded=req.body;
    check(typeof encoded==='string' && encoded.length>0,400,'Select a nonempty document.');
    const data=Buffer.from(encoded,'base64');
    check(data.length<=5242880,413,'Choose a document under 5 MB.');
    check(data.toString('base64')===encoded,400,'Invalid file encoding.');
    const mime=Object.keys(formats).find(type=>data.subarray(0,8).toString('hex').startsWith(formats[type]));
    check(mime,415,'Choose a JPEG, PNG or PDF document.');
    await persistFile(res,req.user.id,'document',mime,data,null);
  });
  api.put('/auth/me/photo',raw,async(req,res)=>saveFile(req,res,'avatar'));
  api.post('/provider/files/:kind',raw,async(req,res)=>saveFile(req,res,z.enum(['image','document']).parse(req.params.kind)));
  async function saveFile(req,res,kind){
    const data=req.body;
    const prefix=Buffer.isBuffer(data)?data.subarray(0,8).toString('hex'):'';
    const mime=Object.keys(formats).find(type=>prefix.startsWith(formats[type]));
    check(mime && req.is('application/octet-stream',mime) &&
      (kind==='document'||mime!=='application/pdf'),415,'Expected JPEG, PNG or a PDF document');
    const id=req.user.id;
    const hasRoom=async()=>(await assets(id)).filter(f=>f.kind===kind).length<6;
    check(await hasRoom(),409,'Six files per type allowed');
    const remote=kind==='document'?null:await cloud.upload(data,mime,kind);
    await persistFile(res,id,kind,mime,data,remote);
  }
  async function persistFile(res,id,kind,mime,data,remote){
    const fileId=await nextId('files');
    try{
      await transaction(async session=>{
        const owner=await users.findOneAndUpdate({id},{$inc:{fileVersion:1}},{session});
        check(owner && (kind==='avatar'||owner.status!=='suspended'),403,'Upload unavailable');
        if(kind==='avatar')await removeFiles({provider:id,kind},session);
        else{
          check(await files.countDocuments({provider:id,kind},{session})<6,409,'Six files per type allowed');
          await users.updateOne({id},{$set:{status:'pending'}},{session});
        }
        await files.insertOne({id:fileId,provider:id,kind,mime,data:remote?null:data,remote:remote?{id:remote.id,format:remote.format}:null},{session});
      });
    }catch(err){
      if(remote&&!err.hasErrorLabel?.('UnknownTransactionCommitResult'))await discard(remote.id);
      throw err;

    }finally{await queueCleanup();}
    res.status(201).json({id:fileId,kind});
  }
  api.delete('/provider/files/:id',async(req,res)=>{
    check(await transaction(session=>removeFiles({id:Number(req.params.id),provider:req.user.id,kind:{$ne:'avatar'}},session)),404,'File unavailable');
    await queueCleanup();
    await pending(req.user.id);
    res.sendStatus(204);
  });
  const approved={role:'provider',status:'approved'};
  async function provider(id){
    const p=await users.findOne({...approved,id:Number(id)});
    check(p,404,'Listing unavailable');
    return p;
  }
  async function card({id,profile,mobile}){
    const {name,...fields}=profile;
    const offerings=(await services(id)).map(s=>({...s,available:fields.available!==false&&s.available}));
    const available=fields.available!==false&&(!offerings.length||offerings.some(s=>s.available));
    return {id,mobile,...fields,available,services:offerings,images:(await assets(id)).filter(f=>f.kind==='image'),
      ...((await reviews.aggregate([{$match:{provider:id}},{$group:{_id:null,rating:{$avg:'$rating'},reviewCount:{$sum:1}}},{$project:{_id:0,rating:{$round:['$rating',2]},reviewCount:1}}]).toArray())[0]||{rating:null,reviewCount:0})};
  }
  api.get('/providers',async(req,res)=>{
    const {q,category,location,pin,limit,offset,sort,nearby}=z.object({
      nearby:z.enum(['true','false']).default('false'),
      sort:z.enum(['recent','rating','price']).default('recent'),
      q:z.string().max(100).default(''),category:z.string().max(500).default(''),
      location:z.string().max(100).default(''),pin:z.string().default(''),
      limit:z.coerce.number().int().min(1).max(50).default(20),
      offset:z.coerce.number().int().nonnegative().default(0)
    }).parse(req.query);
    const saved=req.user.profile;
    const useSaved=nearby==='true'&&!location.trim()&&!pin;
    const area=normalizePlace(saved.area);
    // A city repeated in the area field isn't a specific neighbourhood.
    const place=useSaved?(area&&area!==normalizePlace(saved.city)?saved.area:saved.pin):location.trim();
    const savedPin=useSaved?saved.pin:'';
    const filter={...approved};
    if(pin)filter['profile.pin']=pin;
    const results=[];
    const price=v=>parseFloat(String(v).replace(/^[₹ ]+/,'').replaceAll(',',''))||Infinity;
    for await(const row of users.find(filter,{projection:{profile:1,id:1,mobile:1}}).sort({id:-1})){
      const p=row.profile;
      if(category&&category.toLowerCase()!==p.category.toLowerCase())continue;
      if(!matchesPlace(p.address,p.locations,p.pin,place)&&!(savedPin&&savedPin===p.pin))continue;
      const item=await card(row);
      if(q&&![p.business,p.description,p.category,...item.services.flatMap(s=>[s.name,s.description])].join(' ').toLowerCase().includes(q.toLowerCase()))continue;
      results.push(item);
      if(sort==='recent'&&results.length>=offset+limit)break;
    }
    if(sort==='rating')results.sort((a,b)=>b.rating-a.rating);
    if(sort==='price')results.sort((a,b)=>price(a.pricing)-price(b.pricing));
    res.json(results.slice(offset,offset+limit));

  });
  api.get('/providers/:id',async(req,res)=>res.json(await card(await provider(req.params.id))));
  api.get('/providers/:id/reviews',async(req,res)=>{
    const p=await provider(req.params.id);
    res.json(await reviews.find({provider:p.id},{projection:{_id:0,rating:1,feedback:1}}).toArray());
  });
  api.put('/providers/:id/reviews',async(req,res)=>{
    check(req.user.role==='user',403,'Customers only');
    const {rating,feedback}=z.object({rating:z.number().int().min(1).max(5),feedback:text}).parse(req.body);
    const p=await provider(req.params.id);
    await reviews.updateOne({provider:p.id,author:req.user.id},{$set:{rating,feedback}},{upsert:true});
    res.json(await card(p));
  });
  api.post('/providers/:id/complaints',async(req,res)=>{
    check(req.user.role==='user',403,'Customers only');
    const {message}=z.object({message:text}).parse(req.body);
    const p=await provider(req.params.id),id=await nextId('complaints');
    await tickets.insertOne({id,provider:p.id,author:req.user.id,message,status:'open'});
    res.status(201).json({id,status:'open'});
  });
  api.get('/complaints',async(req,res)=>res.json(await tickets.find({author:req.user.id},{projection:{_id:0}}).toArray()));
  app.use(async(req,res)=>res.status(404).json({message:'Route not found'}));
  app.use((err,req,res,next)=>{
    if(err.code===11000)return res.status(409).json({message:'Duplicate record or registered email/mobile'});
    if(err instanceof z.ZodError) return res.status(400).json({message:err.issues[0].message,fields:err.flatten().fieldErrors});
    if(err.type) return res.status(err.status||400).json({message:'Invalid or oversized request'});
    res.status(err.status||500).json({message:err.status?err.message:'Internal error'});
  });
  return app;
}
// Vercel imports the Express handler. Tests and admin tools use the factory.
const handler=express();
handler.disable('x-powered-by');
handler.get('/',(req,res)=>res.json({service:'svanconnect',health:'/api/health'}));
handler.get(['/favicon.ico','/favicon.png'],(req,res)=>res.sendStatus(204));
let ready;
handler.use(async(req,res,next)=>{
  try {
    ready ??= createApp().catch(error=>{ready=undefined;throw error});
    const app=await ready;
    return app(req,res,next);
  } catch(error) {
    console.error('API initialization failed',error.name,error.code,process.env.MONGODB_URI?'URI configured':'Missing MONGODB_URI');
    res.status(503).json({message:'API unavailable'});
  }
});
module.exports=handler;
module.exports.createApp=createApp;
if(require.main===module){
  const port=Number(process.env.PORT||5000);
  createApp().then(app=>{
  if(process.argv.includes('--check')){console.log('MongoDB connected and indexes ready');return app.locals.client.close()}
  const server=app.listen(port,process.env.HOST||'127.0.0.1');
  server.once('listening',()=>console.log('SvanConnect API on port',port));
  server.once('error',error=>{
    app.locals.client.close();
    console.error('Cannot start SvanConnect:',error.message);
    process.exitCode=1;
  });
  }).catch(()=>{console.error('Startup failed. Check MongoDB URI, network access and database permissions.');process.exitCode=1});
}


