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
let route=this.routes[resource]&&this.routes[resource][operation];
if(!this.baseUrl||!route)throw new AlphaCoreUnavailableError("O contrato de API do Alpha Core ainda não foi disponibilizado para este recurso.");
if(typeof route==="object"){options={...options,method:route.method||options.method||"GET"};route=route.path;}
if(typeof route!=="string"||!route)throw new AlphaCoreUnavailableError("A rota configurada para este recurso é inválida.");
if(options.id){if(!route.includes("{id}"))throw new AlphaCoreUnavailableError("A rota configurada não define o parâmetro {id}.");route=route.replace("{id}",encodeURIComponent(required(options.id,"id")));}
const response=await fetch(this.baseUrl+route,{method:options.method||"GET",headers:{"Accept":"application/json",...(options.headers||{})},body:options.body===undefined?undefined:JSON.stringify(options.body),credentials:"omit"});
if(!response.ok)throw new Error("Alpha Core respondeu com HTTP "+response.status+".");
if(response.status===204)return null;return response.json();
}}
const client=new AlphaCoreClient(window.VAULT_ALPHA_CONFIG||{});
const repositories=Object.fromEntries(["organizations","spaces","profiles","documents","notes"].map(resource=>[resource,{
list:params=>client.request(resource,"list",{method:"POST",body:params||{}}),
get:id=>client.request(resource,"get",{id:required(id,"id")}),
create:value=>client.request(resource,"create",{method:"POST",body:value}),
update:(id,value)=>client.request(resource,"update",{method:"PUT",id:required(id,"id"),body:value}),
remove:id=>client.request(resource,"delete",{method:"DELETE",id:required(id,"id")})
}]));
const apps=Object.freeze([{"name":"Vault","url":"https://vault.korczaktech.com.br"},{"name":"Meet","url":"https://meet.korczaktech.com.br"},{"name":"Nexus","url":"https://nexus.korczaktech.com.br"},{"name":"Nexa","url":"https://nexa.korczaktech.com.br"},{"name":"Korvo","url":"https://korvo.korczaktech.com.br"},{"name":"Veya","url":"https://veya.korczaktech.com.br"},{"name":"Web","url":"https://web.korczaktech.com.br"},{"name":"Formly","url":"https://formly.korczaktech.com.br"},{"name":"Chrona","url":"https://chrona.korczaktech.com.br"},{"name":"Pulse","url":"https://pulse.korczaktech.com.br"},{"name":"Acta","url":"https://acta.korczaktech.com.br"},{"name":"Memo","url":"https://memo.korczaktech.com.br"},{"name":"People","url":"https://people.korczaktech.com.br"},{"name":"Klash","url":"https://klash.korczaktech.com.br"}].map(app=>Object.freeze(app)));
const auth=Object.freeze({login:credentials=>client.request("auth","login",{method:"POST",body:credentials}),register:account=>client.request("auth","register",{method:"POST",body:account})});
window.VaultData=Object.freeze({models:Object.freeze(models),client,repositories,auth,apps,AlphaCoreUnavailableError});
})();