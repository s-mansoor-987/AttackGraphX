const $=id=>document.getElementById(id);async function api(url,body){let r=await fetch('/api/'+url,body===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});let d=await r.json();if(!r.ok)throw Error(typeof d.detail==='string'?d.detail:'Request failed');return d}function run(fn){return async e=>{e?.preventDefault();$('message').textContent='';$('authmessage').textContent='';try{await fn()}catch(e){($('auth').hidden?$('message'):$('authmessage')).textContent=e.message}}}function credentials(){return {username:$('username').value.trim(),password:$('password').value}}function show(on){$('auth').hidden=on;$('workspace').hidden=!on}function graph(d){let svg=$('networkGraph');svg.replaceChildren();let ns='http://www.w3.org/2000/svg',pos={};function el(tag,attrs,text){let e=document.createElementNS(ns,tag);for(let [k,v] of Object.entries(attrs))e.setAttribute(k,v);if(text)e.textContent=text;svg.append(e)}let kinds=['entry','service','host'];for(let [i,k] of kinds.entries()){let nodes=d.nodes.filter(n=>n.kind===k);nodes.forEach((n,j)=>pos[n.id]=[100+i*300,25+(j+1)*270/(nodes.length+1)])}for(let e of d.edges){let [x,y]=pos[e.source],[a,b]=pos[e.target];el('line',{x1:x,y1:y,x2:a,y2:b,stroke:'#64748b','stroke-width':2})}for(let n of d.nodes){let [x,y]=pos[n.id];el('rect',{x:x-65,y:y-13,width:130,height:26,rx:5,fill:({entry:'#a65c2d',service:'#6545a8',host:'#225f9e'})[n.kind]});el('text',{x,y:y+4,'text-anchor':'middle',fill:'white','font-size':12},n.label)}}function rows(id,data){let b=$(id);b.replaceChildren();for(let row of data){let tr=document.createElement('tr');for(let v of row){let td=document.createElement('td');td.textContent=v;tr.append(td)}b.append(tr)}}function lines(id,data){$(id).replaceChildren();for(let v of data){let e=document.createElement('div');e.textContent=v;$(id).append(e)}}function render(d){let f=d.findings;let high=f.filter(x=>x.severity==='High').length,medium=f.filter(x=>x.severity==='Medium').length,critical=f.filter(x=>x.severity==='Critical').length;for(let [id,v] of Object.entries({nHosts:d.hosts.length,nHigh:high,nRisk:d.risk,nPaths:d.paths.length,vTotal:f.length,vCritical:critical,vHigh:high,vMedium:medium,count:f.length,riskValue:d.risk+'/10',mode:d.mode==='demo'?'Synthetic demo':'Live: '+(d.target||'localhost')}))$(id).textContent=v;rows('overviewRows',d.hosts.map(h=>[h.ip,Math.max(0,...f.filter(x=>x.host===h.ip).map(x=>x.score)),f.filter(x=>x.host===h.ip).length]));rows('hostRows',d.hosts.map(h=>[h.ip,h.ports.join(', ')||'None','Not assessed']));rows('findingRows',f.map(x=>[x.host,x.port,x.title,x.score,x.severity,x.cve]));lines('paths',d.paths.map(x=>x.nodes.join(' → ')));lines('recommendations',[...f].sort((a,b)=>b.score-a.score).map(x=>x.host+': '+x.recommendation));lines('threatRows',f.map(x=>x.host+': '+x.title));$('severity').replaceChildren();for(let [label,n] of [['Critical',critical],['High',high],['Medium',medium]]){let e=document.createElement('div');e.className='severity-line';e.textContent=label+' — '+n;let bar=document.createElement('progress');bar.max=Math.max(1,f.length);bar.value=n;e.append(bar);$('severity').append(e)}graph(d)}async function history(){let data=await api('history');$('history').replaceChildren();for(let d of data){let row=document.createElement('div'),b=document.createElement('button'),a=document.createElement('a');b.className='primary-btn';b.textContent=new Date(d.created*1000).toLocaleString()+' '+d.mode;b.onclick=()=>{render(d);document.querySelector('[data-page="dashboard"]').click()};a.textContent='Download PDF';a.href='/api/report/'+d.id;row.append(b,a);$('history').append(row)}if(data.length)render(data[0]);else clearData()}function clearData(){render({hosts:[],findings:[],paths:[],nodes:[],edges:[],risk:0,mode:''});$('mode').textContent='No assessment';$('history').replaceChildren()}$('login').onsubmit=run(async()=>{let u=await api('login',credentials());$('identity').textContent=u.username;$('password').value='';show(true);await history()});function authMode(signup){$('login').hidden=signup;$('signup').hidden=!signup;$('authmessage').textContent=''}$('register').onclick=()=>authMode(true);$('backlogin').onclick=()=>authMode(false);document.querySelectorAll('[data-toggle]').forEach(c=>c.onchange=()=>c.dataset.toggle.split(',').forEach(id=>$(id).type=c.checked?'text':'password'));$('signup').onsubmit=run(async()=>{let username=$('newuser').value.trim(),password=$('newpass').value;if(!strongPassword(password,username))throw Error('Password does not meet the security requirements.');if(password!==$('confirm').value)throw Error('Passwords do not match.');let button=$('signup').querySelector('button.primary');button.disabled=true;try{await api('register',{username,password});try{let u=await api('login',{username,password});$('identity').textContent=u.username;show(true);await history()}catch(e){authMode(false);$('username').value=username;throw Error('Account created. Please sign in. '+e.message)}finally{$('signup').reset()}}finally{button.disabled=false}});/* =========================================================
   ATTACKGRAPHX FRONTEND JAVASCRIPT
========================================================= */


/* =========================================================
   PAGE NAVIGATION
========================================================= */


const buttons =
    document.querySelectorAll(
        ".menu button[data-page]"
    );


const pages =
    document.querySelectorAll(
        ".page"
    );


const topTitle =
    document.getElementById(
        "topTitle"
    );



buttons.forEach(
    function(button) {


        button.addEventListener(
            "click",
            function() {


                /* Get selected page */

                const page =
                    button.getAttribute(
                        "data-page"
                    );


                /* Remove active from menu */

                buttons.forEach(
                    function(btn) {

                        btn.classList.remove(
                            "active"
                        );

                    }
                );


                /* Activate clicked button */

                button.classList.add(
                    "active"
                );


                /* Hide all pages */

                pages.forEach(
                    function(pageElement) {

                        pageElement.classList.remove(
                            "active"
                        );

                    }
                );


                /* Show selected page */

                const selectedPage =
                    document.getElementById(
                        page
                    );


                if (selectedPage) {

                    selectedPage.classList.add(
                        "active"
                    );

                }


                /* Change top bar title */

                topTitle.textContent =
                    button.textContent.trim();


            }
        );

    }
);




$('logout').onclick=run(async()=>{await api('logout',{});clearData();show(false);authMode(false)});async function scan(mode){$('scanStatus').textContent='Assessment running…';try{await api('scan',{mode,target:mode==='local'?$('target').value.trim():'',authorized:mode==='local'&&$('authorized').checked});await history();$('scanStatus').textContent='Assessment complete.'}catch(e){$('scanStatus').textContent=e.message;throw e}}$('demo').onclick=run(()=>scan('demo'));$('local').onclick=run(async()=>{if(!$('authorized').checked)throw Error('Confirm authorization first.');if(!$('target').value.trim())throw Error('Enter a target.');await scan('local')});api('me').then(u=>{$('identity').textContent=u.username;show(true);return history()}).catch(()=>show(false));
function strongPassword(p,u){return p.length>=12&&p.length<=128&&/[A-Z]/.test(p)&&/[a-z]/.test(p)&&/[0-9]/.test(p)&&/[^A-Za-z0-9\s]/.test(p)&&(!u||!p.toLowerCase().includes(u.toLowerCase()))}
for(const id of ['newpass','newuser'])$(id).addEventListener('input',()=>{$('passwordRules').classList.toggle('valid',strongPassword($('newpass').value,$('newuser').value.trim()))});
const profileFields=['first_name','middle_name','last_name','age','email','organization','role'];
function displayProfile(p){$('profileUsername').value=p.username;for(const k of profileFields)$('pf_'+k).value=p[k]??'';$('profileName').textContent=[p.first_name,p.middle_name,p.last_name].filter(Boolean).join(' ')||p.username;$('profileAvatar').textContent=(p.first_name||p.username).slice(0,2).toUpperCase()}
document.querySelector('[data-page="profile"]').addEventListener('click',run(async()=>{ $('profileStatus').textContent='';displayProfile(await api('profile'))}));
$('profileForm').onsubmit=run(async()=>{let p={};for(const k of profileFields)p[k]=k==='age'?($('pf_age').value?Number($('pf_age').value):null):$('pf_'+k).value.trim();displayProfile(await api('profile',p));$('profileStatus').textContent='Profile saved successfully.'});
