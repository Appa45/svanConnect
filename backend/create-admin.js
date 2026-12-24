const {randomBytes,scryptSync}=require('node:crypto');
async function seed(db,email,password){
  if(!email||!password||password.length<12)throw Error('Set ADMIN_EMAIL and ADMIN_PASSWORD (12+ characters)');
  const salt=randomBytes(32).toString('hex');
  const hash=scryptSync(password,salt,64).toString('hex');
  const {value:id}=await db.collection('counters').findOneAndUpdate({_id:'accounts'},{$inc:{value:1}},{upsert:true,returnDocument:'after'});
  await db.collection('accounts').insertOne({id,email:email.trim().toLowerCase(),mobile:null,salt,hash,role:'admin',profile:{name:'Administrator'},status:'active'});
}
module.exports=seed;
if(require.main===module)require('./server').createApp().then(async app=>{
  try{await seed(app.locals.db,process.env.ADMIN_EMAIL,process.env.ADMIN_PASSWORD)}
  finally{await app.locals.client.close()}
}).catch(()=>{console.error('Check database settings, admin credentials and existing admin.');process.exitCode=1});
