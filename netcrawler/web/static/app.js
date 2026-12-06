const ROLES={internet:["Internet","#94a3b8","WAN"],gateway:["Passerelle","#f59e0b","GW"],router:["Routeur","#fb923c","R"],switch:["Switch","#22d3ee","SW"],
switch_presumed:["Switch présumé","#0e7490","SW?"],ap:["Point d'accès","#a78bfa","AP"],local:["Cette machine","#34d399","MOI"],host:["Hôte","#60a5fa","PC"],
server:["Serveur","#38bdf8","SRV"],nas:["NAS","#2dd4bf","NAS"],printer:["Imprimante","#e879f9","IMP"],phone:["Mobile","#f472b6","TEL"],
media:["Multimédia","#fb7185","TV"],iot:["IoT","#facc15","IoT"],camera:["Caméra","#f97316","CAM"],ble:["Bluetooth","#3b82f6","BT"],virtual:["Virtuel / VPN","#c084fc","VPN"],network:["Réseau distant","#2dd4bf","NET"]};
const KINDS={ethernet:["Ethernet","#22d3ee",.55],wifi:["Wi-Fi","#a78bfa",.35],bluetooth:["Bluetooth","#3b82f6",.3],routed:["Routée / Passerelle","#f59e0b",.6],virtual:["Virtuelle / Tunnel","#f472b6",.45],unknown:["Inconnue / Déduite","#64748b",.25]};
const LEN={ethernet:120,wifi:150,bluetooth:90,routed:170,virtual:110,unknown:160};
const INFRA=['gateway','router','switch','switch_presumed','ap'];
const cv=document.getElementById('cv'),cx=cv.getContext('2d');
let W=0,H=0,DPR=1,view={x:0,y:0,k:1},target=null,alpha=1,version=-1,data=null;
const nodes=new Map();let links=[];const off={roles:new Set(),kinds:new Set(),status:new Set()};
let hover=null,hoverLink=null,selected=null,query='',drag=null,pan=null,down=null;
const $=id=>document.getElementById(id);
const esc=s=>String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
function resize(){document.documentElement.style.setProperty('--hh',document.querySelector('header').offsetHeight+2+'px');DPR=window.devicePixelRatio||1;W=cv.clientWidth;H=cv.clientHeight;cv.width=W*DPR;cv.height=H*DPR;if(!view.init){view={x:W/2,y:H/2,k:1,init:1}}}
window.addEventListener('resize',resize);resize();
const toW=(sx,sy)=>[(sx-view.x)/view.k,(sy-view.y)/view.k];

// ---------- Synchronisation avec le serveur ----------
async function poll(){try{const r=await fetch('/api/state?since='+version);const j=await r.json();if(j.changed!==false)apply(j);}catch(e){}setTimeout(poll,700)}
function apply(s){data=s;version=s.version;const now=performance.now();const seen=new Set();
 for(const d of s.devices){seen.add(d.id);let n=nodes.get(d.id);
  if(!n){const nb=s.links.find(l=>l.a===d.id&&nodes.has(l.b)||l.b===d.id&&nodes.has(l.a));const p=nb?nodes.get(nb.a===d.id?nb.b:nb.a):null;
   n={id:d.id,x:(p?p.x:0)+(Math.random()-.5)*80,y:(p?p.y:0)+(Math.random()-.5)*80,vx:0,vy:0,born:now,pin:false};nodes.set(d.id,n);alpha=Math.max(alpha,.8)}
  n.d=d;n.icon=iconOf(d);n.r=['gateway','internet','switch','ap','router','network'].includes(d.role)?21:d.role==='local'?19:d.role==='switch_presumed'?17:15}
 for(const id of [...nodes.keys()])if(!seen.has(id)){nodes.delete(id);alpha=Math.max(alpha,.5)}
 const old=new Map(links.map(l=>[l.id,l]));links=s.links.filter(l=>nodes.has(l.a)&&nodes.has(l.b)).map(l=>({...l,born:old.has(l.id)?old.get(l.id).born:now,seed:old.has(l.id)?old.get(l.id).seed:Math.random()}));
 alpha=Math.max(alpha,.3);ui(s);if(selected){if(selected.t==='n'&&nodes.has(selected.id))openNode(selected.id,true);else if(selected.t==='l')openLink(selected.id,true)}}
function ui(s){const c=s.context||{},p=c.privileges||{};const b=$('priv');b.className='badge '+(c.demo?'demo':p.admin?'hi':'lo');
 b.textContent=c.demo?'Mode démo':'Privilèges : '+(p.level||'?')+(p.active_arp?' · ARP actif':'')+(p.safe_mode?' · sûr':'');
 b.title=(p.methods||[]).join('\n');$('plat').textContent=(c.platform||'')+(s.scan.cidr?' · '+s.scan.cidr:'');
 $('phase').textContent=s.scan.phase+(s.scan.running?' ('+Math.round(s.scan.progress)+' %)':'')+(s.scan.error?' : '+s.scan.error:'');$('phase').title=$('phase').textContent;
 $('live').className='live'+(s.scan.running?' on':'');$('pbar').style.width=(s.scan.running?s.scan.progress:100)+'%';$('pbar').style.opacity=s.scan.running?1:.25;
 $('sN').textContent=s.devices.length;$('sI').textContent=s.devices.filter(d=>INFRA.includes(d.role)).length;$('sL').textContent=s.links.length;
 chips('fRoles',ROLES,off.roles,s.devices.map(d=>d.role));chips('fKinds',KINDS,off.kinds,s.links.map(l=>l.kind));
 chips('fStatus',{confirmed:['Confirmée','#34d399'],deduced:['Déduite','#fbbf24']},off.status,s.links.map(l=>l.status));
 // Rattachement de la machine locale
 const me=s.devices.find(d=>d.is_local);let att='—';
 if(me){const ls=s.links.filter(l=>(l.a===me.id||l.b===me.id)&&['wifi','ethernet','bluetooth'].includes(l.kind));
  att=ls.map(l=>{const o=s.devices.find(d=>d.id===(l.a===me.id?l.b:l.a));const K=KINDS[l.kind]||KINDS.unknown;
   return `<div class="attach" onclick="openLink('${esc(l.id)}')"><b style="color:${K[1]}">${K[0]}</b>${l.meta&&l.meta.iface?' ('+esc(l.meta.iface)+')':''} → <b>${esc(o?o.label:'?')}</b><br><span class="mut">${l.status==='confirmed'?'confirmée':'déduite'} · ${Math.round(l.confidence*100)} %${l.meta&&l.meta.bssid?' · BSSID '+esc(l.meta.bssid):''}</span></div>`}).join('')||'<span class="mut">Pas encore déterminé</span>'}
 $('attach').innerHTML=att;
 // Contexte
 const ifs=(c.interfaces||[]).filter(i=>i.up&&i.kind!=='loopback'&&(i.ipv4||[]).length);
 const wb=c.wifi_by_iface||{};const dh=(c.dhcp||{});const srv=new Set();
 Object.values(dh.leases||{}).forEach(x=>x.server_id&&srv.add(x.server_id));Object.values(dh.discover||{}).forEach(r=>((r||{}).offers||[]).forEach(o=>srv.add(o.server_id||o.src_ip)));
 let h=`IP locale : ${esc(c.local_ip)}<br>Passerelle : ${esc(c.gateway||'—')}`;
 h+=ifs.map(i=>{const w=wb[i.name]||{};return `<br><span class="tag">${esc(i.name)} · ${esc(i.kind)} · ${esc(i.ipv4.map(a=>a.addr).join(', '))}</span>`+
  (w.ssid||w.bssid?`<br>&nbsp;&nbsp;Wi-Fi « ${esc(w.ssid||'?')} » ${w.bssid?'BSSID '+esc(w.bssid):'<i>BSSID inconnu</i>'} ${esc(w.signal||'')}`:'')}).join('');
 if(c.targets)h+=`<br>Réseaux balayés : ${esc((c.targets||[]).map(n=>n.network).join(', '))}`;
 if(srv.size)h+=`<br>Serveur(s) DHCP : ${esc([...srv].join(', '))}${srv.size>1?' <b style="color:var(--warn)">(plusieurs !)</b>':''}`;
 if((c.traceroute||[]).length)h+=`<br>Traceroute : ${esc(c.traceroute.join(' → '))}`;
 if((c.l2_neighbors||[]).length)h+=`<br>Voisins L2 : ${esc(c.l2_neighbors.map(n=>(n.protocol||'')+' '+(n.sys_name||n.chassis_id||n.src_mac||'')).join(', '))}`;
 $('ctx').innerHTML=h;
 const rns=c.remote_networks||[];
 $('rnets').innerHTML=rns.length?rns.map(r=>`<div class="attach" onclick="openNode('rnet:${esc(r.network)}')">${svgIcon('network','#2dd4bf',13)} <b style="color:#2dd4bf">${esc(r.network)}</b>
  <span class="badge ${r.reachable?'hi':'lo'}">${r.reachable?'joignable':'annoncé'}</span>${r.estimated?' <span class="badge">masque estimé</span>':''}<br>
  <span class="mut">via ${esc(r.via||'?')}${r.path&&r.path.length?' · '+esc(r.path.join(' → ')):''}${r.rtt!=null?' · '+r.rtt+' ms':''}</span></div>`).join('')
  :(s.scan.running?'<span class="mut">Recherche en fin de scan…</span>':'<span class="mut">Aucun réseau détecté au-delà des sous-réseaux locaux</span>');
 aiUi(s.ai||{},s.devices);
 $('log').innerHTML=(s.log||[]).slice().reverse().map(l=>`<div>${new Date(l.t*1000).toLocaleTimeString()} · ${esc(l.msg)}</div>`).join('')}
function chips(id,defs,set,vals){const cnt={};vals.forEach(v=>cnt[v]=(cnt[v]||0)+1);
 $(id).innerHTML=Object.keys(defs).filter(k=>cnt[k]).map(k=>`<span class="chip ${set.has(k)?'off':''}" data-k="${k}">${defs===ROLES?svgIcon(ROLE_ICON[k],defs[k][1],14):`<i style="background:${defs[k][1]}"></i>`}${defs[k][0]} <span class="n">${cnt[k]}</span></span>`).join('');
 $(id).querySelectorAll('.chip').forEach(e=>e.onclick=()=>{const k=e.dataset.k;set.has(k)?set.delete(k):set.add(k);e.classList.toggle('off')})}

// ---------- Visibilité / recherche ----------
const nVis=n=>n&&n.d&&!off.roles.has(n.d.role);
const lVis=l=>!off.kinds.has(l.kind)&&!off.status.has(l.status)&&nVis(nodes.get(l.a))&&nVis(nodes.get(l.b));
function match(n){if(!query)return true;const d=n.d;return [d.ip,d.mac,(d.extra_macs||[]).join(' '),d.label,d.hostname,d.vendor,d.model,d.os_guess,(d.ipv6||[]).join(' ')].join(' ').toLowerCase().includes(query)}
function neighbors(id){const s=new Set([id]);for(const l of links)if(lVis(l)){if(l.a===id)s.add(l.b);if(l.b===id)s.add(l.a)}return s}

// ---------- Physique (layout dirigé par forces) ----------
function step(){if(alpha<.004)return;const arr=[...nodes.values()];
 for(let i=0;i<arr.length;i++){const a=arr[i];for(let j=i+1;j<arr.length;j++){const b=arr[j];let dx=a.x-b.x,dy=a.y-b.y,d2=dx*dx+dy*dy;if(d2<1){dx=Math.random();dy=Math.random();d2=1}
  if(d2>360000)continue;const f=2600/d2*alpha,d=Math.sqrt(d2);dx/=d;dy/=d;a.vx+=dx*f;a.vy+=dy*f;b.vx-=dx*f;b.vy-=dy*f}}
 for(const l of links){const a=nodes.get(l.a),b=nodes.get(l.b);if(!a||!b)continue;let dx=b.x-a.x,dy=b.y-a.y,d=Math.sqrt(dx*dx+dy*dy)||1;
  const f=(d-(LEN[l.kind]||130))/d*.05*alpha;a.vx+=dx*f;a.vy+=dy*f;b.vx-=dx*f;b.vy-=dy*f}
 for(const n of arr){n.vx-=n.x*.003*alpha;n.vy-=n.y*.003*alpha;if(n.pin||drag&&drag.n===n){n.vx=n.vy=0;continue}n.vx*=.62;n.vy*=.62;n.x+=n.vx;n.y+=n.vy}
 alpha*=.985}

// ---------- Rendu ----------
function rrect(x,y,w,h,r){cx.beginPath();cx.moveTo(x+r,y);cx.arcTo(x+w,y,x+w,y+h,r);cx.arcTo(x+w,y+h,x,y+h,r);cx.arcTo(x,y+h,x,y,r);cx.arcTo(x,y,x+w,y,r);cx.closePath()}
function drawIcon(name,x,y,size,color){const p=PATHS[name]||PATHS.unknown;cx.save();cx.translate(x-size/2,y-size/2);cx.scale(size/24,size/24);
 cx.strokeStyle=color;cx.lineWidth=2;cx.lineCap='round';cx.lineJoin='round';cx.stroke(p);cx.restore()}
const ease=t=>{t=Math.min(1,Math.max(0,t));const c=1.70158;return 1+(c+1)*Math.pow(t-1,3)+c*Math.pow(t-1,2)};
function draw(now){step();if(target){view.x+=(target.x-view.x)*.14;view.y+=(target.y-view.y)*.14;view.k+=(target.k-view.k)*.14;if(Math.abs(target.k-view.k)<.002&&Math.abs(target.x-view.x)<.5)target=null}
 cx.setTransform(DPR,0,0,DPR,0,0);cx.clearRect(0,0,W,H);
 cx.save();cx.globalAlpha=.25;cx.fillStyle='#1e293b';const g=40*view.k;if(g>12){for(let x=view.x%g;x<W;x+=g)for(let y=view.y%g;y<H;y+=g)cx.fillRect(x,y,1.2,1.2)}cx.restore();
 cx.setTransform(DPR*view.k,0,0,DPR*view.k,DPR*view.x,DPR*view.y);
 const foc=hover?neighbors(hover.id):null,t=now/1000;
 for(const l of links){if(!lVis(l))continue;const a=nodes.get(l.a),b=nodes.get(l.b),K=KINDS[l.kind]||KINDS.unknown;
  const app=Math.min(1,(now-l.born)/700);let al=(foc?(foc.has(l.a)&&foc.has(l.b)?1:.06):.75)*app;if(query&&!(match(a)||match(b)))al*=.15;
  if(hoverLink===l||selected&&selected.t==='l'&&selected.id===l.id)al=1;
  cx.globalAlpha=al;cx.strokeStyle=K[1];cx.lineWidth=(1+2.2*l.confidence)/Math.sqrt(view.k);
  cx.setLineDash(l.kind==='wifi'?(l.status==='deduced'?[2,7]:[3,4]):(l.status==='deduced'?[6,5]:[]));
  const ex=a.x+(b.x-a.x)*app,ey=a.y+(b.y-a.y)*app;cx.beginPath();cx.moveTo(a.x,a.y);cx.lineTo(ex,ey);cx.stroke();cx.setLineDash([]);
  if(app===1&&al>.3){const np=l.status==='confirmed'?2:1;for(let k=0;k<np;k++){const p=(t*K[2]+l.seed+k/np)%1;const px=a.x+(b.x-a.x)*p,py=a.y+(b.y-a.y)*p;
   cx.beginPath();cx.fillStyle=K[1];cx.shadowColor=K[1];cx.shadowBlur=10;cx.arc(px,py,2.3/Math.sqrt(view.k),0,7);cx.fill();cx.shadowBlur=0}}}
 cx.globalAlpha=1;
 for(const n of nodes.values()){if(!nVis(n))continue;const d=n.d,R=ROLES[d.role]||ROLES.host,s=ease((now-n.born)/650);if(s<=0)continue;
  let al=foc?(foc.has(n.id)?1:.15):1;if(query&&!match(n))al=.12;cx.globalAlpha=al;const r=n.r*s,ic=n.icon||(n.icon=iconOf(d));
  // Halo animé des équipements d'infrastructure
  if(['gateway','switch','ap','router','local'].includes(d.role)){cx.strokeStyle=R[1];cx.globalAlpha=al*.22;cx.lineWidth=1.5;const g=r+6+Math.sin(t*2+n.x)*2;rrect(n.x-g,n.y-g,2*g,2*g,g*.42);cx.stroke();cx.globalAlpha=al}
  // Tuile sombre (masque les liaisons sous l'icône) + lueur de la couleur du rôle
  cx.fillStyle='#0c1322';cx.shadowColor=R[1];cx.shadowBlur=hover===n?26:12;rrect(n.x-r,n.y-r,2*r,2*r,r*.38);cx.fill();cx.shadowBlur=0;
  cx.lineWidth=1;cx.strokeStyle=R[1]+(hover===n?'aa':'55');if(d.synthetic||d.role==='switch_presumed')cx.setLineDash([3,3]);cx.stroke();cx.setLineDash([]);
  drawIcon(ic,n.x,n.y,r*1.3,R[1]);
  if(selected&&selected.t==='n'&&selected.id===n.id){cx.strokeStyle='#fff';cx.lineWidth=1.5;const g=r+4+Math.sin(t*4)*1.5;rrect(n.x-g,n.y-g,2*g,2*g,g*.4);cx.stroke()}
  if(n.pin){cx.fillStyle='#fff';cx.beginPath();cx.arc(n.x+r*.9,n.y-r*.9,2.5,0,7);cx.fill()}
  if(d.ai&&d.ai.role){cx.fillStyle='#c4b5fd';cx.font=`700 ${Math.max(8,r*.55)}px Inter,system-ui,sans-serif`;cx.textAlign='center';cx.textBaseline='middle';cx.fillText('✦',n.x-r*.95,n.y-r*.95)}
  cx.textAlign='center';cx.textBaseline='middle';
  if(view.k>.55||hover===n||foc&&foc.has(n.id)){const lb=d.label||'';cx.fillStyle='#cbd5e1';cx.font='12px Inter,system-ui,sans-serif';cx.fillText(lb.length>28?lb.slice(0,27)+'…':lb,n.x,n.y+r+12);
   const sub=d.ip&&lb!==d.ip?d.ip:(d.model&&!lb.includes(d.model)?d.model:'');if(sub){cx.fillStyle='#64748b';cx.font='10px ui-monospace,monospace';cx.fillText(sub,n.x,n.y+r+25)}}}
 cx.globalAlpha=1;requestAnimationFrame(draw)}
requestAnimationFrame(draw);

// ---------- Interactions ----------
function hitNode(wx,wy){let best=null,bd=1e9;for(const n of nodes.values()){if(!nVis(n))continue;const d=Math.hypot(n.x-wx,n.y-wy);if(d<n.r+5&&d<bd){bd=d;best=n}}return best}
function hitLink(wx,wy){const tol=7/view.k;let best=null,bd=tol;for(const l of links){if(!lVis(l))continue;const a=nodes.get(l.a),b=nodes.get(l.b);
 const dx=b.x-a.x,dy=b.y-a.y,L=dx*dx+dy*dy||1;let u=((wx-a.x)*dx+(wy-a.y)*dy)/L;u=Math.max(0,Math.min(1,u));const d=Math.hypot(a.x+u*dx-wx,a.y+u*dy-wy);if(d<bd){bd=d;best=l}}return best}
const pos=e=>{const r=cv.getBoundingClientRect();return [e.clientX-r.left,e.clientY-r.top]};
cv.addEventListener('mousedown',e=>{const [sx,sy]=pos(e),[wx,wy]=toW(sx,sy);down=[sx,sy];target=null;const n=hitNode(wx,wy);
 if(n){drag={n,ox:wx-n.x,oy:wy-n.y,pinBefore:n.pin,moved:false};alpha=Math.max(alpha,.3)}else pan={sx,sy,vx:view.x,vy:view.y};cv.style.cursor='grabbing'});
window.addEventListener('mousemove',e=>{const [sx,sy]=pos(e),[wx,wy]=toW(sx,sy);
 if(drag){if(down&&Math.hypot(sx-down[0],sy-down[1])>=4)drag.moved=true;if(drag.moved){drag.n.x=wx-drag.ox;drag.n.y=wy-drag.oy;drag.n.pin=true;alpha=Math.max(alpha,.25)}return}
 if(pan){view.x=pan.vx+sx-pan.sx;view.y=pan.vy+sy-pan.sy;return}
 if(e.target!==cv){return}hover=hitNode(wx,wy);hoverLink=hover?null:hitLink(wx,wy);cv.style.cursor=hover||hoverLink?'pointer':'grab';
 const tip=$('tip');if(hover||hoverLink){tip.style.opacity=1;tip.style.left=e.clientX+14+'px';tip.style.top=e.clientY+14+'px';
  tip.innerHTML=hover?`<b>${esc(hover.d.label)}</b><br>${svgIcon(hover.icon,(ROLES[hover.d.role]||ROLES.host)[1],13)} ${esc(TYPE_LABELS[hover.icon]||'')} · ${esc((ROLES[hover.d.role]||[''])[0])} · ${Math.round(hover.d.role_conf*100)} %${hover.d.ai&&hover.d.ai.role?' <span style="color:#c4b5fd">✦ IA</span>':''}${hover.d.model?'<br>'+esc(hover.d.model):''}<br><span class="mut">${esc(hover.d.ip||hover.d.mac)}</span>`
  :`<b>${esc((KINDS[hoverLink.kind]||KINDS.unknown)[0])}</b> · ${hoverLink.status==='confirmed'?'confirmée':'déduite'} · ${Math.round(hoverLink.confidence*100)} %`}else tip.style.opacity=0});
window.addEventListener('mouseup',e=>{const [sx,sy]=pos(e);const click=down&&Math.hypot(sx-down[0],sy-down[1])<4;
 if(click&&e.target===cv){const [wx,wy]=toW(sx,sy);const n=hitNode(wx,wy);if(n){if(drag&&!drag.moved)n.pin=drag.pinBefore;openNode(n.id)}else{const l=hitLink(wx,wy);if(l)openLink(l.id);else closeDrawer()}}
 drag=null;pan=null;down=null;cv.style.cursor='grab'});
cv.addEventListener('dblclick',e=>{const [wx,wy]=toW(...pos(e));const n=hitNode(wx,wy);if(n){n.pin=false;alpha=Math.max(alpha,.4)}});
cv.addEventListener('wheel',e=>{e.preventDefault();target=null;const [sx,sy]=pos(e);const k=Math.min(4,Math.max(.15,view.k*Math.exp(-e.deltaY*.0015)));
 view.x=sx-(sx-view.x)*k/view.k;view.y=sy-(sy-view.y)*k/view.k;view.k=k},{passive:false});
// Tactile : un doigt = mêmes gestes que la souris (glisser, toucher pour ouvrir) ; deux doigts = pincer/déplacer
let pinch=null,lastTap=0;
$('bside').onclick=()=>document.body.classList.toggle('side');
cv.addEventListener('pointerdown',()=>document.body.classList.remove('side'));
const mouse=(type,t,el)=>(el||window).dispatchEvent(new MouseEvent(type,{clientX:t.clientX,clientY:t.clientY,bubbles:true}));
cv.addEventListener('touchstart',e=>{e.preventDefault();$('tip').style.opacity=0;
 if(e.touches.length===1){const t=e.touches[0];const now=Date.now();
  if(now-lastTap<300)cv.dispatchEvent(new MouseEvent('dblclick',{clientX:t.clientX,clientY:t.clientY}));lastTap=now;mouse('mousedown',t,cv);return}
 drag=null;pan=null;down=null;const [a,b]=e.touches,[ax,ay]=pos(a),[bx,by]=pos(b);
 pinch={d:Math.hypot(ax-bx,ay-by)||1,cx:(ax+bx)/2,cy:(ay+by)/2,k:view.k,vx:view.x,vy:view.y};target=null},{passive:false});
cv.addEventListener('touchmove',e=>{e.preventDefault();
 if(pinch&&e.touches.length>=2){const [a,b]=e.touches,[ax,ay]=pos(a),[bx,by]=pos(b),cx=(ax+bx)/2,cy=(ay+by)/2;
  const k=Math.min(4,Math.max(.15,pinch.k*Math.hypot(ax-bx,ay-by)/pinch.d));
  view.k=k;view.x=cx-(pinch.cx-pinch.vx)*k/pinch.k;view.y=cy-(pinch.cy-pinch.vy)*k/pinch.k;return}
 if(e.touches.length===1&&!pinch){const t=e.touches[0];
  if(down&&Math.hypot(pos(t)[0]-down[0],pos(t)[1]-down[1])<10)return; // tolérance du doigt
  mouse('mousemove',t)}},{passive:false});
cv.addEventListener('touchend',e=>{e.preventDefault();
 if(pinch){if(e.touches.length===0)pinch=null;return}
 const t=e.changedTouches[0];if(!down)return;const [sx,sy]=pos(t);
 if(Math.hypot(sx-down[0],sy-down[1])<10){down=[sx,sy];if(drag)drag.moved=false} // un toucher = un clic
 mouse('mouseup',t,cv)},{passive:false});
function fit(){const vs=[...nodes.values()].filter(n=>nVis(n)&&(!query||match(n)));if(!vs.length)return;let x0=1e9,y0=1e9,x1=-1e9,y1=-1e9;
 for(const n of vs){x0=Math.min(x0,n.x);y0=Math.min(y0,n.y);x1=Math.max(x1,n.x);y1=Math.max(y1,n.y)}
 const k=Math.min(2.2,Math.max(.2,Math.min(W/(x1-x0+220),H/(y1-y0+220))));target={k,x:W/2-(x0+x1)/2*k,y:H/2-(y0+y1)/2*k}}
$('bfit').onclick=fit;
$('bexp').onclick=()=>{if(!data)return;const b=new Blob([JSON.stringify(data,null,2)],{type:'application/json'});const a=document.createElement('a');
 a.href=URL.createObjectURL(b);a.download='netcrawler-'+new Date().toISOString().replace(/[:.]/g,'-')+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000)};
$('q').addEventListener('input',e=>{query=e.target.value.trim().toLowerCase()});
$('q').addEventListener('keydown',e=>{if(e.key==='Enter'){const n=[...nodes.values()].find(n=>nVis(n)&&match(n));if(n){target={k:1.6,x:W/2-n.x*1.6,y:H/2-n.y*1.6};openNode(n.id)}}});
document.addEventListener('keydown',e=>{if(['INPUT','SELECT','TEXTAREA'].includes(e.target.tagName)||!$('aimodal').hidden)return;if(e.key==='Escape')closeDrawer();if(e.key==='/'){e.preventDefault();$('q').focus()}if(e.key==='f')fit()});
$('bscan').onclick=async()=>{const r=await fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({cidr:$('cidr').value.trim()||null})});const j=await r.json();
 if(!j.ok)alert(j.error);else{nodes.clear();links=[];closeDrawer();version=-1}};
$('bcancel').onclick=()=>fetch('/api/cancel',{method:'POST'});

// ---------- Fiches détaillées ----------
const pct=v=>`<span class="conf" style="color:${v>=.75?'#34d399':v>=.5?'#fbbf24':'#f87171'}">${Math.round(v*100)} %</span>`;
const evs=list=>(list||[]).map(e=>`<div class="ev"><div class="bar"><i style="width:${Math.round(e.weight*100)}%"></i></div><div>${esc(e.detail)}<br><small>${esc(e.source)} · poids ${e.weight}</small></div></div>`).join('')||'<span class="mut">Aucune</span>';
const kv=rows=>'<table class="kv">'+rows.filter(r=>r[1]!==''&&r[1]!=null&&!(Array.isArray(r[1])&&!r[1].length)).map(r=>`<tr><td>${r[0]}</td><td>${r[2]?r[1]:esc(Array.isArray(r[1])?r[1].join(', '):r[1])}</td></tr>`).join('')+'</table>';
const raw=(t,o)=>o&&Object.keys(o).length?`<div class="sec"><details><summary>${t}</summary><pre>${esc(JSON.stringify(o,null,2))}</pre></details></div>`:'';
function openDrawer(html){$('dc').innerHTML=html;$('drawer').classList.add('open')}
function closeDrawer(){$('drawer').classList.remove('open');selected=null}
function openNode(id,refresh){const n=nodes.get(id);if(!n)return;const d=n.d,R=ROLES[d.role]||ROLES.host;selected={t:'n',id};if(refresh&&!$('drawer').classList.contains('open'))return;
 const ls=links.filter(l=>l.a===id||l.b===id);const ctx=data.context||{};const sn=d.snmp||{},ent=sn.entity||{};
 const ifs=d.is_local?(ctx.interfaces||[]).filter(i=>i.up&&i.ipv4&&i.ipv4.length).map(i=>{const w=(ctx.wifi_by_iface||{})[i.name]||{};
  return `<span class="tag">${esc(i.name)} · ${esc(i.kind)} · ${esc(i.ipv4.map(a=>a.addr).join(', '))}${i.mac?' · '+esc(i.mac):''}${w.bssid?' · BSSID '+esc(w.bssid):''}</span>`}).join(''):'';
 const alts=Object.entries((d.raw||{}).role_alternatives||{}).map(([r,p])=>`<span class="tag">${esc((ROLES[r]||[r])[0])} ${Math.round(p*100)} %</span>`).join('');
 const http=Object.entries(d.http||{}).map(([p,h])=>`<div class="lnk" style="cursor:default"><b>port ${esc(p)}</b> ${h.status?'· '+esc(h.status):''} ${h.title?'· « '+esc(h.title)+' »':''}<br><small class="mut">${esc([h.server,(h.cert_names||[]).join(', '),h.auth].filter(Boolean).join(' · '))}</small></div>`).join('');
 const ai=d.ai||{};
 const aiSec=ai.role||ai.device_type?`<div class="sec aisec"><h3>✦ Analyse IA <span class="mut">· ${esc(ai.llm||'')}</span></h3>${kv([
  ['Type',`${svgIcon(ai.device_type,'#c4b5fd',14)} ${esc(TYPE_LABELS[ai.device_type]||ai.device_type)}`,1],['Rôle proposé',`${esc((ROLES[ai.role]||[ai.role||'—'])[0])} · ${pct(ai.confidence||0)}`,1],
  ['Connexion',{wifi:'Wi-Fi',ethernet:'Filaire'}[ai.medium]||''],['Système',ai.os],['Constructeur',ai.vendor],['Modèle',ai.device_model]])}
  ${ai.reason?`<div class="aireason">${esc(ai.reason)}</div>`:''}</div>`
  :`<div class="sec aisec"><h3>✦ Analyse IA</h3><span class="mut">Pas encore analysé.</span> <button class="ai sm" onclick="runAI()">Lancer l'analyse</button></div>`;
 const rn=(d.raw||{}).remote;
 const rnSec=rn?`<div class="sec"><h3>Réseau privé distant</h3>${kv([['Réseau',rn.network+(rn.estimated?' (masque estimé)':'')],
  ['État',rn.reachable?`<span class="badge hi">joignable</span>${rn.hops?' en '+rn.hops+' saut(s)':''}${rn.rtt!=null?' · '+rn.rtt+' ms':''}`:'<span class="badge lo">annoncé, sans réponse</span>',1],
  ['Routé par',rn.via],['Interface du routeur',rn.router_ip],['Saut suivant (SNMP)',rn.next_hop],['Adresse sondée',rn.probe],
  ['Chemin',(rn.path||[]).length?[...rn.path,rn.probe].join(' → '):'']])}
  <div style="margin-top:6px">${(rn.sources||[]).map(s=>`<span class="tag">${esc(s)}</span>`).join('')}</div></div>`:'';
 const ws=d.role==='network'?'':aiSec;
 openDrawer(`<div class="mut" style="font-size:12px">${esc(R[0])}${d.synthetic&&!rn?' · nœud déduit (non joignable directement)':''}</div>
 <div class="dhead"><span class="dico" style="color:${R[1]};border-color:${R[1]}55">${svgIcon(n.icon,R[1],30)}</span><h2>${esc(d.label)}</h2></div>
 <div><span class="badge" style="color:${R[1]};border-color:${R[1]}55">${esc(R[0])}</span> <span class="badge">${esc(TYPE_LABELS[n.icon]||'')}</span> confiance ${pct(d.role_conf)} ${d.alive&&!rn?'<span class="badge hi">actif</span>':''}</div>
 ${rnSec}${ws}
 ${rn?'':`<div class="sec"><h3>Identité</h3>${kv([['IP',d.ip],['MAC',d.mac?d.mac+(d.random_mac?' (aléatoire)':''):''],['Autres MAC',d.extra_macs],['IPv6',d.ipv6],
  ['Constructeur',d.vendor],['Modèle',d.model],['N° de série',d.serial],['Firmware / version',d.firmware],['Système (estimé)',d.os_guess],['Nom d\'hôte',d.hostname],
  ['Noms par source',Object.entries(d.names||{}).filter(([k,v])=>v).map(([k,v])=>`<span class="tag">${esc(k)} : ${esc(v)}</span>`).join(''),1],
  ['Vu sur',d.ifaces_seen],['Sources',d.sources]])}</div>
 <div class="sec"><h3>État et latence</h3>${kv([['RTT moyen',d.rtt_avg!=null?d.rtt_avg+' ms':''],['Gigue',d.jitter!=null?d.jitter+' ms':''],['Échantillons',d.rtts],['TTL',d.ttl],['Interface',d.iface],
  ['Uptime (SNMP)',sn.uptime_s?Math.round(sn.uptime_s/3600)+' h':''],['Emplacement (SNMP)',sn.sysLocation]])}</div>
 ${ifs?`<div class="sec"><h3>Interfaces locales</h3>${ifs}</div>`:''}
 ${d.is_local||d.is_gateway?`<div class="sec"><details><summary>Routes</summary><pre>${esc((ctx.routes||[]).join('\n'))}</pre></details></div>`:''}
 ${(sn.ssids||[]).length||(sn.radio_macs||[]).length?`<div class="sec"><h3>Wi-Fi (SNMP)</h3>${kv([['SSID',sn.ssids],['Radios',sn.radio_ifaces],['MAC radio',sn.radio_macs],['Clients',(sn.wifi_clients||[]).length||sn.wifi_station_count||'']])}</div>`:''}
 <div class="sec"><h3>Ports et services</h3>${Object.entries(d.ports||{}).map(([p,b])=>`<span class="tag">${p}${b?' · '+esc(b):''}</span>`).join('')||'<span class="mut">Aucun port ouvert détecté</span>'}
  ${(d.services||[]).length?'<div style="margin-top:6px">'+d.services.map(s=>`<span class="tag">${esc(s)}</span>`).join('')+'</div>':''}</div>
 ${http?`<div class="sec"><h3>Interfaces web</h3>${http}</div>`:''}`}
 ${(sn.ip_addrs||[]).length||(sn.routes||[]).length?`<div class="sec"><h3>Routage (SNMP)</h3>${(sn.ip_addrs||[]).map(a=>`<span class="tag">${esc(a.ip)}/${esc(a.prefix)}</span>`).join('')}
  ${(sn.routes||[]).length?`<table class="kv" style="margin-top:6px"><tr><td>Destination</td><td>Saut suivant</td></tr>${sn.routes.slice(0,40).map(r=>`<tr><td>${esc(r.network)}</td><td>${esc(r.next_hop&&r.next_hop!=='0.0.0.0'?r.next_hop:'direct')}</td></tr>`).join('')}</table>`:''}</div>`:''}
 ${(d.raw||{}).trace_router?`<div class="sec"><h3>Traceroute</h3>Routeur relais au saut ${esc(d.raw.trace_router.hop)} vers ${esc((d.raw.trace_router.towards||[]).join(', '))}</div>`:''}
 <div class="sec"><h3>Pourquoi ce rôle ?</h3>${evs(d.role_evidence)}${alts?`<div style="margin-top:8px"><small class="mut">Autres hypothèses :</small> ${alts}</div>`:''}</div>
 <div class="sec"><h3>Liaisons (${ls.length})</h3>${ls.map(l=>{const o=nodes.get(l.a===id?l.b:l.a);const K=KINDS[l.kind]||KINDS.unknown;return `<div class="lnk" onclick="openLink('${esc(l.id)}')">
  <b style="color:${K[1]}">${K[0]}</b> → ${esc(o?o.d.label:'?')} · ${l.status==='confirmed'?'confirmée':'déduite'} · ${pct(l.confidence)}<br><small class="mut">${esc(l.explanation)}</small></div>`}).join('')}</div>
 ${raw('SNMP',d.snmp)}${raw('DHCP',d.dhcp)}${raw('Découverte constructeur (Ubiquiti / MikroTik)',d.disco)}${raw('mDNS',d.mdns)}${raw('SSDP / UPnP',d.ssdp)}
 ${raw('WS-Discovery',d.wsd)}${raw('NetBIOS',d.netbios)}${raw('LLMNR',d.llmnr)}${raw('HTTP / TLS',d.http)}${raw('Bluetooth LE',d.ble)}${raw('Bluetooth classique',d.bt)}${raw('Données brutes',d.raw)}`)}
function openLink(id,refresh){const l=links.find(x=>x.id===id);if(!l)return;selected={t:'l',id};if(refresh&&!$('drawer').classList.contains('open'))return;const K=KINDS[l.kind]||KINDS.unknown,a=nodes.get(l.a),b=nodes.get(l.b);
 if(!a||!b)return;
 openDrawer(`<div class="mut" style="font-size:12px">Liaison</div><h2 style="color:${K[1]}">${K[0]}</h2>
 <div><span class="badge ${l.status==='confirmed'?'hi':'lo'}">${l.status==='confirmed'?'Confirmée':'Déduite'}</span> confiance ${pct(l.confidence)}</div>
 <div class="sec"><h3>Extrémités</h3><div class="lnk" onclick="openNode('${esc(l.a)}')">${esc(a.d.label)} <span class="mut">${esc(a.d.ip)}</span></div><div class="lnk" onclick="openNode('${esc(l.b)}')">${esc(b.d.label)} <span class="mut">${esc(b.d.ip)}</span></div></div>
 <div class="sec"><h3>Explication</h3>${esc(l.explanation)}</div>
 <div class="sec"><h3>Critères (${l.evidence.length})</h3>${evs(l.evidence)}</div>${raw('Métadonnées',l.meta)}`)}
// ---------- Analyse IA ----------
const AI_STATE={idle:['Prête','mut'],running:['En cours…','run'],done:['Terminée','ok'],error:['Erreur','bad'],unconfigured:['Non configurée','warn']};
function aiUi(a,devs){const st=AI_STATE[a.state]||AI_STATE.idle,n=devs.filter(d=>d.ai&&d.ai.role).length;
 const prov=(aiSettings&&aiSettings.providers&&aiSettings.providers[a.provider]||{}).label||a.provider||'';
 let h=`<div class="aist ${st[1]}"><i></i>${st[0]}${a.state==='running'&&a.progress!=null?' · '+Math.round(a.progress*100)+' %':''}</div>`;
 if(!a.configured&&a.state!=='running')h+=`<div class="mut">Aucun fournisseur détecté. <a href="#" onclick="openAiSettings();return false">Configurer une clé gratuite</a> ou lancer Ollama.</div>`;
 else h+=`<div class="mut">${esc(prov)}${a.model?' · '+esc(a.model):''}${a.auto?' · auto':''}</div>`;
 if(a.message&&a.state!=='idle')h+=`<div class="aimsg">${esc(a.message)}</div>`;
 if(n)h+=`<div class="mut">${n} appareil(s) qualifié(s) ✦</div>`;
 if(a.summary)h+=`<div class="aisum">${esc(a.summary)}</div>`;
 $('aiBox').innerHTML=h;$('bai').disabled=a.state==='running';$('bai').classList.toggle('busy',a.state==='running')}
async function runAI(){const r=await fetch('/api/ai/analyze',{method:'POST',headers:{'Content-Type':'application/json'},body:'{"force":true}'});const j=await r.json();
 if(!j.ok){if(/configur/i.test(j.error||''))openAiSettings();else alert(j.error)}}
let aiSettings=null;
async function loadAiSettings(){try{aiSettings=await (await fetch('/api/ai/settings')).json()}catch(e){}return aiSettings}
function aiProvUi(){const p=$('aiprov').value,P=(aiSettings.providers||{})[p]||{},env=(aiSettings.env_keys||{})[p];
 $('aikeyrow').style.display=['auto','off','ollama'].includes(p)?'none':'';$('aiurlrow').style.display=['custom','ollama'].includes(p)?'':'none';
 $('aimodel').placeholder=P.model||(p==='auto'?'selon le fournisseur détecté':'choisi automatiquement');
 $('aikey').placeholder=p===aiSettings.provider&&aiSettings.key_set?'Clé enregistrée '+aiSettings.key_hint+' (laisser vide pour conserver)':env?'Clé trouvée dans l\'environnement':'Collez votre clé gratuite';
 let hint='';if(p==='auto')hint='Utilise la première clé trouvée dans l\'environnement (GROQ_API_KEY, GEMINI_API_KEY, OPENROUTER_API_KEY, CEREBRAS_API_KEY), sinon Ollama s\'il tourne en local.'+(aiSettings.resolved&&aiSettings.resolved.provider?' Actuellement : '+esc((aiSettings.providers[aiSettings.resolved.provider]||{}).label)+'.':'');
 else if(p==='off')hint='L\'analyse IA est désactivée.';
 else if(p==='ollama')hint='100 % local : installez Ollama puis <code>ollama pull qwen2.5:7b</code> (ou llama3.1). <a href="'+P.key_url+'" target="_blank" rel="noopener">ollama.com</a>';
 else if(P.key_url)hint=`Clé gratuite : <a href="${P.key_url}" target="_blank" rel="noopener">${esc(P.key_url.replace(/^https?:\/\//,''))}</a>`;
 $('aiprovhint').innerHTML=hint}
async function openAiSettings(){await loadAiSettings();if(!aiSettings)return;const sel=$('aiprov');
 sel.innerHTML=`<option value="auto">Automatique</option>`+Object.entries(aiSettings.providers).map(([k,v])=>`<option value="${k}">${esc(v.label)}${aiSettings.env_keys[k]?' (clé détectée)':''}</option>`).join('')+`<option value="off">Désactivée</option>`;
 sel.value=aiSettings.provider;$('aimodel').value=aiSettings.model||'';$('aiurl').value=aiSettings.url||'';$('aikey').value='';$('aiauto').checked=aiSettings.auto;$('aimsg').textContent='';
 aiProvUi();$('aimodal').hidden=false}
$('aiprov').onchange=aiProvUi;
$('aiclose').onclick=()=>$('aimodal').hidden=true;
$('aimodal').addEventListener('mousedown',e=>{if(e.target.id==='aimodal')$('aimodal').hidden=true});
$('aisave').onclick=async()=>{const body={provider:$('aiprov').value,model:$('aimodel').value.trim(),url:$('aiurl').value.trim(),auto:$('aiauto').checked};
 const k=$('aikey').value.trim();if(k)body.key=k;
 const j=await (await fetch('/api/ai/settings',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})).json();
 if(!j.ok){$('aimsg').textContent=j.error;return}aiSettings=j.settings;$('aimsg').textContent='Enregistré ✓';setTimeout(()=>$('aimodal').hidden=true,500)};
$('bai').onclick=runAI;$('baiset').onclick=openAiSettings;
document.addEventListener('keydown',e=>{if(e.key==='Escape')$('aimodal').hidden=true});
loadAiSettings();

poll();setTimeout(fit,2500);setInterval(()=>{if(data&&data.scan.running)fit()},6000);
