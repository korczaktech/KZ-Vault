(() => {
"use strict";
const required=(value,field)=>{if(typeof value!=="string"||!value.trim())throw new TypeError(field+" é obrigatório.");return value.trim();};
const optionalString=value=>value==null?null:String(value);
const models={
organization:v=>({id:required(v.id,"id"),name:required(v.name,"name"),slug:required(v.slug,"slug"),createdAt:optionalString(v.createdAt)}),
space:v=>({id:required(v.id,"id"),organizationId:required(v.organizationId,"organizationId"),name:required(v.name,"name"),description:optionalString(v.description),createdAt:optionalString(v.createdAt)}),
profile:v=>({id:required(v.id,"id"),displayName:required(v.displayName,"displayName"),email:required(v.email,"email"),avatarUrl:optionalString(v.avatarUrl)}),
document:v=>({id:required(v.id,"id"),organizationId:required(v.organizationId,"organizationId"),spaceId:optionalString(v.spaceId),name:required(v.name,"name"),contentType:required(v.contentType,"contentType"),sizeBytes:Number(v.sizeBytes||0),omegaManifestId:optionalString(v.omegaManifestId),createdAt:optionalString(v.createdAt),updatedAt:optionalString(v.updatedAt),ownerId:required(v.ownerId,"ownerId")}),
note:v=>({id:required(v.id,"id"),organizationId:required(v.organizationId,"organizationId"),spaceId:optionalString(v.spaceId),title:required(v.title,"title"),body:String(v.body||""),ownerId:required(v.ownerId,"ownerId"),createdAt:optionalString(v.createdAt),updatedAt:optionalString(v.updatedAt)})
};
class AlphaCoreUnavailableError extends Error{constructor(message){super(message);this.name="AlphaCoreUnavailableError";}}
class AlphaCoreClient{
constructor(config={}){this.baseUrl=String(config.baseUrl||"").replace(/\/$/,"");this.routes=config.routes||{};}
async request(resource,operation,options={}){
const route=this.routes[resource]&&this.routes[resource][operation];
if(!this.baseUrl||!route)throw new AlphaCoreUnavailableError("O contrato de API do Alpha Core ainda não foi disponibilizado para este recurso.");
const response=await fetch(this.baseUrl+route,{method:options.method||"GET",headers:{"Accept":"application/json",...(options.headers||{})},body:options.body===undefined?undefined:JSON.stringify(options.body),credentials:"omit"});
if(!response.ok)throw new Error("Alpha Core respondeu com HTTP "+response.status+".");
if(response.status===204)return null;return response.json();
}}
const client=new AlphaCoreClient(window.VAULT_ALPHA_CONFIG||{});
const repositories=Object.fromEntries(["organizations","spaces","profiles","documents","notes"].map(resource=>[resource,{
list:params=>client.request(resource,"list",{method:"POST",body:params||{}}),
get:id=>client.request(resource,"get",{headers:{"X-Resource-Id":required(id,"id")}}),
create:value=>client.request(resource,"create",{method:"POST",body:value}),
update:(id,value)=>client.request(resource,"update",{method:"PUT",headers:{"X-Resource-Id":required(id,"id")},body:value}),
remove:id=>client.request(resource,"delete",{method:"DELETE",headers:{"X-Resource-Id":required(id,"id")}})
}]));
window.VaultData=Object.freeze({models:Object.freeze(models),client,repositories,AlphaCoreUnavailableError});
})();