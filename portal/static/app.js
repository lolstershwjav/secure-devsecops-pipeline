"use strict";
let token = "";
const el = id => document.getElementById(id);
async function request(path, method="GET", body) {
  const response = await fetch(path,{method,headers:{"Content-Type":"application/json", ...(token?{"Authorization":"Bearer "+token}:{})},...(body?{body:JSON.stringify(body)}:{})});
  if (!response.ok) throw new Error("Request failed ("+response.status+")");
  return response.status===204?null:response.json();
}
function message(text){el("message").textContent=text;}
function clearSession(){token="";el("workspace").hidden=true;el("logout").hidden=true;el("login").hidden=false;el("queue").replaceChildren();}
async function refresh(){
  const items=await request("/api/incidents");
  el("queue").replaceChildren();
  if(!items.length){const p=document.createElement("p");p.textContent="No incidents yet.";el("queue").append(p);}
  for(const item of items){
    const row=document.createElement("article");row.className="incident";
    const title=document.createElement("strong");title.textContent=item.title;
    const detail=document.createElement("p");detail.textContent=item.description;
    const tag=document.createElement("p");tag.className="tag";tag.textContent="Severity: "+item.severity+" · #"+item.id;
    const select=document.createElement("select");select.setAttribute("aria-label","Incident status");
    for(const status of ["open","investigating","closed"]){const option=document.createElement("option");option.value=status;option.textContent=status;select.append(option);}
    select.value=item.status;
    select.addEventListener("change",async()=>{try{await request("/api/incidents/"+item.id,"PATCH",{status:select.value});message("Status updated.");}catch(e){message(e.message);await refresh();}});
    row.append(title,tag,detail,select);el("queue").append(row);
  }
}
el("loginForm").addEventListener("submit",async e=>{e.preventDefault();try{const data=await request("/api/login","POST",{username:el("username").value,password:el("password").value});token=data.token;el("password").value="";el("identity").textContent=data.username+" · "+data.role;el("login").hidden=true;el("workspace").hidden=false;el("logout").hidden=false;message("");await refresh();}catch(err){message(err.message);}});
el("createForm").addEventListener("submit",async e=>{e.preventDefault();try{await request("/api/incidents","POST",{title:el("title").value,description:el("description").value,severity:el("severity").value});el("createForm").reset();message("Incident created.");await refresh();}catch(err){message(err.message);}});
el("refresh").addEventListener("click",()=>refresh().catch(e=>message(e.message)));
el("logout").addEventListener("click",async()=>{try{await request("/api/logout","POST");}catch(e){message(e.message);}finally{clearSession();}});
