const test=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs");
const vm=require("node:vm");
const source=fs.readFileSync("app.js","utf8");
function load(config={},fetchImpl=async()=>({ok:true,status:200,json:async()=>({items:[]})})){
  const context={window:{VAULT_ALPHA_CONFIG:config},fetch:fetchImpl,TypeError,Error,String,Number,Object,JSON};
  vm.runInNewContext(source,context);
  return context.window.VaultData;
}
test("valida os modelos de domínio e rejeita identificadores vazios",()=>{
  const data=load();
  assert.equal(data.models.organization({id:"org-1",name:"Equipe",slug:"equipe"}).name,"Equipe");
  assert.throws(()=>data.models.space({id:"s1",organizationId:"",name:"Espaço"}),/organizationId é obrigatório/);
  assert.equal(data.models.document({id:"d1",organizationId:"o1",name:"Arquivo",contentType:"application/pdf",ownerId:"u1"}).sizeBytes,0);
});
test("não inventa endpoints quando a configuração do Alpha Core está ausente",async()=>{
  const data=load();
  await assert.rejects(data.repositories.documents.list(),error=>error.name==="AlphaCoreUnavailableError");
});
test("usa somente a rota explicitamente configurada e não envia credenciais do navegador",async()=>{
  let observed;
  const data=load({baseUrl:"https://alpha.example",routes:{documents:{list:"/vault/documents"}}},async(url,options)=>{observed={url,options};return {ok:true,status:200,json:async()=>({items:[]})};});
  const result=await data.repositories.documents.list({limit:10});
  assert.equal(observed.url,"https://alpha.example/vault/documents");
  assert.equal(observed.options.credentials,"omit");
  assert.equal(observed.options.method,"POST");
  assert.equal(result.items.length,0);
});

test("resolve identificadores somente em rotas declaradas com placeholder",async()=>{
  let requestedUrl="";
  const data=load({baseUrl:"https://alpha.example",routes:{documents:{get:{method:"GET",path:"/vault/documents/{id}"}}}},async(url)=>{requestedUrl=url;return {ok:true,status:200,json:async()=>({id:"doc/42"})};});
  await data.repositories.documents.get("doc/42");
  assert.equal(requestedUrl,"https://alpha.example/vault/documents/doc%2F42");
});

test("expõe operações de login e cadastro sem inventar rotas",async()=>{
  const data=load();
  await assert.rejects(data.auth.login({email:"a@b.com",password:"12345678"}),error=>error.name==="AlphaCoreUnavailableError");
  await assert.rejects(data.auth.register({name:"Ana",email:"a@b.com",password:"12345678"}),error=>error.name==="AlphaCoreUnavailableError");
});

test("publica os endereços oficiais dos 14 aplicativos Korczak",()=>{
  const data=load();
  assert.equal(data.apps.length,14);
  for(const app of data.apps){
    assert.equal(app.url,`https://${app.name.toLowerCase()}.korczaktech.com.br`);
  }
});

test("interface permite navegar pela sidebar e exige os dois aceites no cadastro",()=>{
  const html=fs.readFileSync("index.html","utf8");
  assert.match(html, /\$\$\("\.nav-item"\)\.forEach/);
  assert.match(html, /id="acceptTerms" type="checkbox" required/);
  assert.match(html, /id="acceptPrivacy" type="checkbox" required/);
  assert.match(html, /if\(!\$\("#acceptTerms"\)\.checked\|\|!\$\("#acceptPrivacy"\)\.checked\)/);
});

test("registra cliques em todos os itens da sidebar sem usar forEach em querySelector único",()=>{
  const html=fs.readFileSync("index.html","utf8");
  assert.match(html, /\$\$\("\.nav-item"\)\.forEach\(button=>button\.addEventListener\("click"/);
  assert.doesNotMatch(html, /(^|[^$])\$\("\.nav-item"\)\.forEach/);
});
