const {randomBytes,scryptSync}=require('node:crypto');
const fs=require('node:fs');
const path=require('node:path');
const createApp=require('./server');

function createAdmin(db,email,password){
  const salt=randomBytes(32).toString('hex');
  const hash=scryptSync(password,salt,64).toString('hex');
  db.prepare(`INSERT INTO accounts(email,mobile,salt,hash,role,profile,status)
    VALUES(?,NULL,?,?,'admin',?,'active')`).run(email,salt,hash,JSON.stringify({name:'Administrator'}));
}

module.exports=createAdmin;
if(require.main===module){
  const db=createApp().locals.db;
  const email='admin@svanconnect.local';
  const output=path.join(__dirname,'admin-login.local.txt');
  const password=randomBytes(18).toString('base64url');
  db.exec('BEGIN IMMEDIATE');
  let written=false;
  try{
    if(db.prepare("SELECT 1 FROM accounts WHERE role='admin' OR email=?").get(email))
      throw Error('An admin or matching email already exists. No account was changed.');
    createAdmin(db,email,password);
    fs.writeFileSync(output,'Email: '+email+'\nPassword: '+password+'\n',{flag:'wx',mode:0o600});
    written=true;
    db.exec('COMMIT');
    console.log('Admin created. Save the credentials from admin-login.local.txt and remove that file.');
  }catch(error){
    db.exec('ROLLBACK');
    if(written)fs.unlinkSync(output);
    throw error;
  }
}
