const cloudinary = require('./cloudinary');
const express = require('express');
const {rateLimit} = require('express-rate-limit');
const {DatabaseSync} = require('node:sqlite');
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

function createApp(file = require('node:path').join(__dirname,'data.sqlite'), adminKey = process.env.ADMIN_KEY, cloud=cloudinary()){
  const db = new DatabaseSync(file);
  db.function('matches_place',{deterministic:true},matchesPlace);
  db.exec(`
    PRAGMA foreign_keys=ON;
    CREATE TABLE IF NOT EXISTS accounts(
      id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE, mobile TEXT UNIQUE,
      salt TEXT, hash TEXT, role TEXT, profile TEXT, status TEXT,
      acceptedAt TEXT DEFAULT CURRENT_TIMESTAMP);
    CREATE UNIQUE INDEX IF NOT EXISTS one_admin ON accounts(role) WHERE role='admin';
    CREATE TABLE IF NOT EXISTS sessions(
      token TEXT PRIMARY KEY, account INTEGER REFERENCES accounts ON DELETE CASCADE, expires INTEGER);
    CREATE TABLE IF NOT EXISTS files(
      id INTEGER PRIMARY KEY AUTOINCREMENT, provider INTEGER REFERENCES accounts ON DELETE CASCADE,
      kind TEXT, mime TEXT, data BLOB);
    CREATE TABLE IF NOT EXISTS cloud_assets(
      file INTEGER PRIMARY KEY REFERENCES files ON DELETE CASCADE,
      publicId TEXT UNIQUE NOT NULL, format TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS deletions(publicId TEXT PRIMARY KEY);
    CREATE TABLE IF NOT EXISTS pending_photos(
      publicId TEXT PRIMARY KEY, owner INTEGER NOT NULL, expires INTEGER NOT NULL);
    CREATE TRIGGER IF NOT EXISTS remove_cloud_file AFTER DELETE ON cloud_assets
      BEGIN INSERT OR IGNORE INTO deletions VALUES(OLD.publicId); END;
    CREATE TABLE IF NOT EXISTS services(
      id INTEGER PRIMARY KEY AUTOINCREMENT, provider INTEGER REFERENCES accounts ON DELETE CASCADE,
      name TEXT, description TEXT, pricing TEXT, imageId INTEGER REFERENCES files ON DELETE SET NULL);
    CREATE TABLE IF NOT EXISTS reviews(
      author INTEGER REFERENCES accounts ON DELETE CASCADE,
      provider INTEGER REFERENCES accounts ON DELETE CASCADE,
      rating INTEGER, feedback TEXT, PRIMARY KEY(author,provider));
    CREATE TABLE IF NOT EXISTS complaints(
      id INTEGER PRIMARY KEY AUTOINCREMENT, author INTEGER REFERENCES accounts ON DELETE SET NULL,
      provider INTEGER REFERENCES accounts ON DELETE SET NULL, message TEXT,
      status TEXT DEFAULT 'open', createdAt TEXT DEFAULT CURRENT_TIMESTAMP);
  `);
  const run=(sql,...args)=>db.prepare(sql).run(...args);
  const one=(sql,...args)=>db.prepare(sql).get(...args);
  const all=(sql,...args)=>db.prepare(sql).all(...args);
  if(!all('PRAGMA table_info(services)').some(column=>column.name==='available')){
    db.exec('ALTER TABLE services ADD COLUMN available INTEGER NOT NULL DEFAULT 1 CHECK(available IN (0,1))');
  }
  const account=id=>one('SELECT * FROM accounts WHERE id=?',id);
  const assets=id=>all("SELECT id,kind,mime FROM files WHERE provider=? AND kind!='avatar'",id);
  const services=id=>all('SELECT id,name,description,pricing,imageId,available FROM services WHERE provider=? ORDER BY id DESC',id)
    .map(row=>({...row,available:Boolean(row.available)}));
  const avatar=id=>one("SELECT id FROM files WHERE provider=? AND kind='avatar'",id)?.id??null;
  async function cleanup(){
    const now=Date.now();
    run('INSERT OR IGNORE INTO deletions SELECT publicId FROM pending_photos WHERE expires<=?',now);
    run('DELETE FROM pending_photos WHERE expires<=?',now);
    for(const {publicId} of all('SELECT publicId FROM deletions LIMIT 20')){
      try{
        await cloud.destroy(publicId);
        run('DELETE FROM deletions WHERE publicId=?',publicId);
      }catch{break;}
    }
  }
  function queueCleanup(){
    cleanup().catch(()=>console.warn('Cloudinary cleanup deferred'));
  }
  if(file!==':memory:')queueCleanup();
  function self({id,email,mobile,role,profile,status}){
    const fields=JSON.parse(profile);
    return {id,email,mobile,role,status,available:true,...fields,name:fields.business||fields.name,
      contactName:fields.name,files:assets(id),avatarId:avatar(id),services:services(id)};
  }
  function issue(res,row){
    const token=random(), expires=Date.now()+(row.role==='admin'?3600000:7*86400000);
    run('DELETE FROM sessions WHERE expires<=?',Date.now());
    run('INSERT INTO sessions VALUES(?,?,?)',digest(token),row.id,expires);
    res.json({token,expires,user:self(row)});
  }
  const app=express(), api=express.Router();
  app.locals.db=db;
  app.disable('x-powered-by');
  app.use('/api',api);
  api.use((req,res,next)=>{res.set('Cache-Control','no-store');next()});
  api.get('/health',(req,res)=>res.json({ok:true,service:'svanconnect',businessImageUploads:true,adminLogin:true}));
  api.use('/auth',rateLimit({windowMs:60000,limit:30,message:{message:'Try again later'}}));
  api.use(express.json({limit:'32kb'}));
  api.post('/auth/register',async(req,res)=>{
    const {email,password,confirm,terms,role,mobile,...profile}=registration.parse(req.body);
    const salt=random(), hash=(await derive(password,salt,64)).toString('hex');
    const result=run('INSERT OR IGNORE INTO accounts(email,mobile,salt,hash,role,profile,status) VALUES(?,?,?,?,?,?,?)',
      email,mobile,salt,hash,role,JSON.stringify(profile),role==='provider'?'pending':'active');
    check(result.changes,409,'Email or mobile already registered');
    issue(res.status(201),account(result.lastInsertRowid));
  });
  api.post('/auth/login',async(req,res)=>{
    const {email,password}=credentials.parse(req.body);
    const row=one('SELECT * FROM accounts WHERE email=?',email);
    const key=await derive(password,row?.salt||random(),64);
    check(row && crypto.timingSafeEqual(key,Buffer.from(row.hash,'hex')),401,'Invalid credentials');
    issue(res,row);
  });
  api.use((req,res,next)=>{
    const bearer=/^Bearer (\S+)$/i.exec(req.get('authorization')||'')?.[1];
    check(bearer,401,'Sign in required');
    req.token=digest(bearer);
    if(adminKey && adminKey.length>=32 && crypto.timingSafeEqual(Buffer.from(req.token),Buffer.from(digest(adminKey)))){
      req.admin=true;
    } else {
      req.user=one('SELECT a.* FROM accounts a JOIN sessions s ON s.account=a.id WHERE s.token=? AND s.expires>?',req.token,Date.now());
      check(req.user,401,'Session expired or invalid');
      req.admin=req.user.role==='admin';
    }
    next();
  });
  api.get('/files/:id',async(req,res)=>{
    const f=one('SELECT f.*,a.status FROM files f JOIN accounts a ON a.id=f.provider WHERE f.id=?',req.params.id);
    check(f && (req.admin || f.provider===req.user.id || (f.kind==='image' && f.status==='approved')),404,'File unavailable');
    const remote=one('SELECT * FROM cloud_assets WHERE file=?',f.id);
    const data=remote?await cloud.read(remote.publicId,remote.format):Buffer.from(f.data);
    res.set('X-Content-Type-Options','nosniff').type(f.mime).send(data);
  });
  api.use('/admin',(req,res,next)=>{check(req.admin,403,'Admin only');next()});
  api.get('/admin/providers',(req,res)=>res.json(all("SELECT * FROM accounts WHERE role='provider' ORDER BY (status='pending') DESC,id DESC").map(self)));
  api.patch('/admin/providers/:id',(req,res)=>{
    const {status}=z.object({status:z.enum(['approved','rejected','suspended'])}).parse(req.body);
    const p=account(req.params.id);
    check(p?.role==='provider',404,'Provider not found');
    if(status==='approved'){
      const kinds=new Set(assets(p.id).map(f=>f.kind));
      check(kinds.has('document') && kinds.has('image'),409,'Upload an image and verification document first');
    }
    run('UPDATE accounts SET status=? WHERE id=?',status,p.id);
    res.json(self(account(p.id)));
  });
  api.get('/admin/complaints',(req,res)=>res.json(all('SELECT * FROM complaints ORDER BY id DESC')));
  api.patch('/admin/complaints/:id',(req,res)=>{
    const {status}=z.object({status:z.enum(['open','investigating','resolved','dismissed'])}).parse(req.body);
    check(run('UPDATE complaints SET status=? WHERE id=?',status,req.params.id).changes,404,'Complaint not found');
    res.json({status});
  });
  api.use((req,res,next)=>{check(req.user,403,'App account required');next()});
  api.get('/auth/me',(req,res)=>res.json(self(req.user)));
  api.post('/auth/logout',(req,res)=>{
    run('DELETE FROM sessions WHERE token=?',req.token);
    res.sendStatus(204);
  });
  api.use((req,res,next)=>{check(!req.admin,403,'Use the admin dashboard');next()});
  const signPhoto=kind=>(req,res)=>{
    if(kind==='image')check(assets(req.user.id).filter(f=>f.kind==='image').length<6,409,'Six business photos allowed');
    const signed=cloud.signPhoto(kind);
    run('INSERT INTO pending_photos VALUES(?,?,?)',signed.fields.public_id,req.user.id,Date.now()+3600000);
    res.json(signed);
  };
  const confirmPhoto=kind=>async(req,res)=>{
    const {publicId}=z.object({publicId:text}).strict().parse(req.body);
    const owner=req.user.id;
    check(publicId.startsWith('svanconnect/'+kind+'/') && one('SELECT 1 FROM pending_photos WHERE publicId=? AND owner=? AND expires>?',publicId,owner,Date.now()),
      403,'Photo upload expired or belongs to another account.');
    const remote=await cloud.verifyPhoto(publicId);
    check(run('DELETE FROM pending_photos WHERE publicId=? AND owner=?',publicId,owner).changes,409,'Photo already confirmed.');
    const mime=remote.format==='jpg'?'image/jpeg':'image/'+remote.format;
    persistFile(res,owner,kind,mime,null,remote);
  };
  const photoLimit=rateLimit({windowMs:60000,limit:20,message:{message:'Too many uploads. Wait one minute and retry.'}});
  api.post('/auth/me/photo/signature',photoLimit,signPhoto('avatar'));
  api.patch('/auth/me/photo',confirmPhoto('avatar'));
  api.get('/auth/me/photo',(req,res)=>{
    const id=avatar(req.user.id);
    check(id,404,'No profile photo');
    res.json({id,url:'/api/files/'+id});
  });
  api.delete('/auth/me/photo',(req,res)=>{
    run("DELETE FROM files WHERE provider=? AND kind='avatar'",req.user.id);
    queueCleanup();
    res.sendStatus(204);
  });
  api.patch('/auth/me',(req,res)=>{
    const user=req.user;
    check(user.role==='user',403,'Use the provider profile endpoint');
    const edits=z.object({name:text,city:text,area:text,pin:basic.shape.pin})
      .partial().strict().parse(req.body);
    check(Object.keys(edits).length,400,'Include profile changes');
    run('UPDATE accounts SET profile=? WHERE id=?',
      JSON.stringify({...JSON.parse(user.profile),...edits}),user.id);
    res.json(self(account(user.id)));
  });
  api.delete('/auth/me',(req,res)=>{
    run('DELETE FROM accounts WHERE id=?',req.user.id);
    queueCleanup();
    res.sendStatus(204);
  });
  api.use('/provider',(req,res,next)=>{
    check(req.user.role==='provider' && req.user.status!=='suspended',403,'Provider access required');
    next();
  });
  function pending(id){
    run("UPDATE accounts SET status='pending' WHERE id=?",id);
  }
  api.patch('/provider/profile',(req,res)=>{
    const fields=listing.partial().strict().parse(req.body);
    check(Object.keys(fields).length,400,'Include listing changes');
    const p=req.user;
    run("UPDATE accounts SET profile=?,status='pending' WHERE id=?",JSON.stringify({...JSON.parse(p.profile),...fields}),p.id);
    res.json(self(account(p.id)));
  });
  api.get('/provider/services',(req,res)=>res.json(services(req.user.id)));
  const availability=z.object({available:z.boolean()}).strict();
  api.patch('/provider/availability',(req,res)=>{
    const {available}=availability.parse(req.body);
    run("UPDATE accounts SET profile=json_set(profile,'$.available',json(?)) WHERE id=?",JSON.stringify(available),req.user.id);
    res.json(self(account(req.user.id)));
  });
  api.patch('/provider/services/:id/availability',(req,res)=>{
    const {available}=availability.parse(req.body);
    const result=run('UPDATE services SET available=? WHERE id=? AND provider=?',Number(available),req.params.id,req.user.id);
    check(result.changes,404,'Service not found');
    res.json(self(account(req.user.id)));
  });
  api.post('/provider/services',(req,res)=>{
    const id=req.user.id;
    const {name,description,pricing,imageId}=z.object({
      name:text,description:text,pricing:text,imageId:z.number().int().positive().nullable().default(null)
    }).strict().parse(req.body);
    if(imageId)check(assets(id).some(f=>f.kind==='image'&&f.id===imageId),400,'Select your own service image');
    check(services(id).length<30,409,'Maximum 30 services');
    pending(id);
    const result=run('INSERT INTO services(provider,name,description,pricing,imageId) VALUES(?,?,?,?,?)',id,name,description,pricing,imageId);
    res.status(201).json({id:result.lastInsertRowid,name,description,pricing,imageId,available:true});
  });
  api.delete('/provider/services/:id',(req,res)=>{
    check(run('DELETE FROM services WHERE id=? AND provider=?',req.params.id,req.user.id).changes,404,'Service unavailable');
    pending(req.user.id);
    res.sendStatus(204);
  });
  const formats={'image/jpeg':'ffd8ff','image/png':'89504e470d0a1a0a','application/pdf':'255044462d'};
  const raw=express.raw({type:[...Object.keys(formats),'application/octet-stream'],limit:'5mb'});
  api.post('/provider/files/image/signature',photoLimit,signPhoto('image'));
  api.patch('/provider/files/image',confirmPhoto('image'));
  api.post('/provider/files/document',express.text({type:'text/plain',limit:'7mb'}),(req,res,next)=>{
    if(!req.is('text/plain'))return next();
    const encoded=req.body;
    check(typeof encoded==='string' && encoded.length>0,400,'Select a nonempty document.');
    const data=Buffer.from(encoded,'base64');
    check(data.length<=5242880,413,'Choose a document under 5 MB.');
    check(data.toString('base64')===encoded,400,'Invalid file encoding.');
    const mime=Object.keys(formats).find(type=>data.subarray(0,8).toString('hex').startsWith(formats[type]));
    check(mime,415,'Choose a JPEG, PNG or PDF document.');
    persistFile(res,req.user.id,'document',mime,data,null);
  });
  api.put('/auth/me/photo',raw,(req,res)=>saveFile(req,res,'avatar'));
  api.post('/provider/files/:kind',raw,(req,res)=>saveFile(req,res,z.enum(['image','document']).parse(req.params.kind)));
  async function saveFile(req,res,kind){
    const data=req.body;
    const prefix=Buffer.isBuffer(data)?data.subarray(0,8).toString('hex'):'';
    const mime=Object.keys(formats).find(type=>prefix.startsWith(formats[type]));
    check(mime && req.is('application/octet-stream',mime) &&
      (kind==='document'||mime!=='application/pdf'),415,'Expected JPEG, PNG or a PDF document');
    const id=req.user.id;
    const hasRoom=()=>assets(id).filter(f=>f.kind===kind).length<6;
    check(hasRoom(),409,'Six files per type allowed');
    const remote=kind==='document'?null:await cloud.upload(data,mime,kind);
    persistFile(res,id,kind,mime,data,remote);
  }
  function persistFile(res,id,kind,mime,data,remote){
    db.exec('BEGIN IMMEDIATE');
    let fileId;
    try{
      const owner=account(id);
      check(owner && (kind==='avatar'||owner.status!=='suspended'),403,'Upload unavailable');
      check(assets(id).filter(f=>f.kind===kind).length<6,409,'Six files per type allowed');
      if(kind==='avatar')run("DELETE FROM files WHERE provider=? AND kind='avatar'",id);
      else pending(id);
      fileId=run('INSERT INTO files(provider,kind,mime,data) VALUES(?,?,?,?)',id,kind,mime,remote?null:data).lastInsertRowid;
      if(remote)run('INSERT INTO cloud_assets VALUES(?,?,?)',fileId,remote.id,remote.format);
      db.exec('COMMIT');
    }catch(err){
      db.exec('ROLLBACK');
      if(remote)run('INSERT OR IGNORE INTO deletions VALUES(?)',remote.id);
      throw err;
    }finally{queueCleanup();}
    res.status(201).json({id:fileId,kind});
  }
  api.delete('/provider/files/:id',(req,res)=>{
    check(run("DELETE FROM files WHERE id=? AND provider=? AND kind!='avatar'",req.params.id,req.user.id).changes,404,'File unavailable');
    queueCleanup();
    pending(req.user.id);
    res.sendStatus(204);
  });
  const approved="SELECT id,mobile,profile FROM accounts WHERE role='provider' AND status='approved'";
  function provider(id){
    const p=one(approved+' AND id=?',id);
    check(p,404,'Listing unavailable');
    return p;
  }
  function card({id,profile,mobile}){
    const {name,...fields}=JSON.parse(profile);
    const offerings=services(id).map(s=>({...s,available:fields.available!==false&&s.available}));
    const available=fields.available!==false&&(!offerings.length||offerings.some(s=>s.available));
    return {id,mobile,...fields,available,services:offerings,images:assets(id).filter(f=>f.kind==='image'),
      ...one('SELECT round(avg(rating),2) AS rating,count(*) AS reviewCount FROM reviews WHERE provider=?',id)};
  }
  api.get('/providers',(req,res)=>{
    const {q,category,location,pin,limit,offset,sort,nearby}=z.object({
      nearby:z.enum(['true','false']).default('false'),
      sort:z.enum(['recent','rating','price']).default('recent'),
      q:z.string().max(100).default(''),category:z.string().max(500).default(''),
      location:z.string().max(100).default(''),pin:z.string().default(''),
      limit:z.coerce.number().int().min(1).max(50).default(20),
      offset:z.coerce.number().int().nonnegative().default(0)
    }).parse(req.query);
    const saved=JSON.parse(req.user.profile);
    const useSaved=nearby==='true'&&!location.trim()&&!pin;
    const area=normalizePlace(saved.area);
    // A city repeated in the area field isn't a specific neighbourhood.
    const place=useSaved?(area&&area!==normalizePlace(saved.city)?saved.area:saved.pin):location.trim();
    const savedPin=useSaved?saved.pin:'';
    const order = {
      recent:'id DESC',
      rating:'(SELECT avg(rating) FROM reviews WHERE provider=accounts.id) DESC, id DESC',
      price:"CASE WHEN ltrim(profile->>'pricing',' ₹') GLOB '[0-9]*' THEN CAST(replace(ltrim(profile->>'pricing',' ₹'),',','') AS REAL) END ASC NULLS LAST, id DESC"
    }[sort];
    const results=all(approved+` AND (instr(lower((profile->>'business')||' '||(profile->>'description')||' '||(profile->>'category')),lower(?))
      OR EXISTS(SELECT 1 FROM services WHERE provider=accounts.id AND instr(lower(name||' '||description),lower(?))))
      AND (?='' OR lower(profile->>'category')=lower(?))
      AND (matches_place(profile->>'address',profile->>'locations',profile->>'pin',?)
        OR (?!='' AND profile->>'pin'=?))
      AND (?='' OR profile->>'pin'=?)
      ORDER BY ${order} LIMIT ? OFFSET ?`,q,q,category,category,place,savedPin,savedPin,pin,pin,limit,offset);
    res.json(results.map(card));
  });
  api.get('/providers/:id',(req,res)=>res.json(card(provider(req.params.id))));
  api.get('/providers/:id/reviews',(req,res)=>{
    res.json(all('SELECT rating,feedback FROM reviews WHERE provider=?',provider(req.params.id).id));
  });
  api.put('/providers/:id/reviews',(req,res)=>{
    check(req.user.role==='user',403,'Customers only');
    const {rating,feedback}=z.object({rating:z.number().int().min(1).max(5),feedback:text}).parse(req.body);
    const p=provider(req.params.id);
    run('INSERT OR REPLACE INTO reviews VALUES(?,?,?,?)',req.user.id,p.id,rating,feedback);
    res.json(card(p));
  });
  api.post('/providers/:id/complaints',(req,res)=>{
    check(req.user.role==='user',403,'Customers only');
    const {message}=z.object({message:text}).parse(req.body);
    const result=run('INSERT INTO complaints(author,provider,message) VALUES(?,?,?)',req.user.id,provider(req.params.id).id,message);
    res.status(201).json({id:result.lastInsertRowid,status:'open'});
  });
  api.get('/complaints',(req,res)=>res.json(all('SELECT * FROM complaints WHERE author=?',req.user.id)));
  app.use((req,res)=>res.status(404).json({message:'Route not found'}));
  app.use((err,req,res,next)=>{
    if(err instanceof z.ZodError) return res.status(400).json({message:err.issues[0].message,fields:err.flatten().fieldErrors});
    if(err.type) return res.status(err.status||400).json({message:'Invalid or oversized request'});
    res.status(err.status||500).json({message:err.status?err.message:'Internal error'});
  });
  return app;
}
module.exports=createApp;
if(require.main===module){
  const port=Number(process.env.PORT||5000);
  const server=createApp().listen(port,process.env.HOST||'127.0.0.1');
  server.once('listening',()=>console.log('SvanConnect API on port',port));
  server.once('error',error=>{
    console.error('Cannot start SvanConnect:',error.message);
    process.exitCode=1;
  });
}

