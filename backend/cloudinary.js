const crypto = require('node:crypto');
const {v2:sdk} = require('cloudinary');
const path = require('node:path');
const fs = require('node:fs');
const envFile = path.join(__dirname, '.env');
if (fs.existsSync(envFile)) process.loadEnvFile(envFile);

function error(status, message) {
  return Object.assign(new Error(message), {status});
}
function cloudFailure(e){
  const status=e?.http_code||e?.error?.http_code;
  const code=e?.cause?.code||e?.code||e?.error?.code;
  if(status===401||status===403)return error(502,'Cloudinary rejected API access. Check the backend cloud name, key and secret.');
  if(status===429||status===420)return error(503,'Cloudinary rate limit reached. Try again later.');
  if(status===404)return error(502,'Cloudinary could not find the uploaded image.');
  if(['ENOTFOUND','EAI_AGAIN'].includes(code))return error(502,'The backend cannot resolve Cloudinary. Check DNS on the server.');
  if(e?.name==='TimeoutError'||code==='ETIMEDOUT')return error(504,'Cloudinary timed out. Check the server internet connection.');
  return error(502,'The backend could not reach Cloudinary. Check its internet connection and proxy settings.');
}

module.exports = function cloudinary(env = process.env, send = fetch, lookup = sdk.api.resource) {
  const {CLOUDINARY_CLOUD_NAME:cloud, CLOUDINARY_API_KEY:key, CLOUDINARY_API_SECRET:secret} = env;
  const config={cloud_name:cloud,api_key:key,api_secret:secret,secure:true};
  function configured(){
    if (!cloud || !key || !secret || !/^[\w-]+$/.test(cloud))
      throw error(503, 'Configure Cloudinary in backend/.env and restart the API.');
  }
  async function call(url, options) {
    configured();
    try {
      const response = await send(url, {...options, signal:AbortSignal.timeout(25000)});
      if (response.ok) return response;
      if (response.status === 400) throw error(422,'Cloudinary rejected this image. Check the file and upload settings.');
      throw {http_code:response.status};
    } catch (e) {
      if (e.status === 422) throw e;
      throw cloudFailure(e);
    }
  }
  async function post(action, params, file) {
    params.timestamp = String(Math.floor(Date.now()/1000));
    params.type = 'authenticated';
    const canonical = Object.keys(params).sort().map(k=>k+'='+params[k]).join('&');
    const signature = crypto.createHash('sha256').update(canonical+secret).digest('hex');
    const form = new FormData();
    for(const [keyName,value] of Object.entries({...params,signature,api_key:key})) form.append(keyName,value);
    if(file) form.append('file',file,'photo');
    const result = await call('https://api.cloudinary.com/v1_1/'+cloud+'/image/'+action,{method:'POST',body:form});
    return result.json();
  }
  return {
    signPhoto(kind){
      configured();
      const params={
        timestamp:Math.floor(Date.now()/1000),
        public_id:'svanconnect/'+kind+'/'+crypto.randomUUID(),
        type:'authenticated',overwrite:'false',allowed_formats:'jpg,jpeg,png,webp'
      };
      return {
        uploadUrl:'https://api.cloudinary.com/v1_1/'+cloud+'/image/upload',
        fields:{...params,api_key:key,signature:sdk.utils.api_sign_request(params,secret)}
      };
    },
    async verifyPhoto(id){
      configured();
      let asset;
      try{
        asset=await lookup(id,{...config,resource_type:'image',type:'authenticated',timeout:20000});
      }catch(e){
        throw cloudFailure(e);
      }
      if(asset.public_id!==id || asset.resource_type!=='image' || asset.type!=='authenticated' ||
         !['png','jpg','jpeg','webp'].includes(asset.format) || !Number.isSafeInteger(asset.bytes) ||
         asset.bytes<1 || asset.bytes>5242880 || !Number.isSafeInteger(asset.version))
        throw error(422,'Expected a JPG, PNG or WebP image up to 5 MB.');
      return {id,format:asset.format};
    },
    async upload(bytes,mime,kind) {
      const id='svanconnect/'+kind+'/'+crypto.randomUUID();
      const result=await post('upload',{public_id:id,overwrite:'false'},new Blob([bytes],{type:mime}));
      if(result.public_id!==id || !['jpg','png'].includes(result.format))
        throw error(502,'Unexpected Cloudinary image response.');
      return {id,format:result.format};
    },
    async read(id,format) {
      configured();
      const url=sdk.url(id,{...config,type:'authenticated',sign_url:true,format,force_version:false});
      const response=await call(url,{});
      if(!response.headers.get('content-type')?.startsWith('image/')) throw error(502,'Invalid image response.');
      return Buffer.from(await response.arrayBuffer());
    },
    async destroy(id) {
      const result=await post('destroy',{public_id:id,invalidate:'true'});
      if(!['ok','not found'].includes(result.result)) throw error(502,'Unable to delete image.');
    }
  };
};
