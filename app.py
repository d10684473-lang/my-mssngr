<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ramplez</title>
<link rel="manifest" href="/static/manifest.json">
<style>
*{box-sizing:border-box;font-family:system-ui,Segoe UI,Roboto,sans-serif}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:linear-gradient(135deg,#e6eff1,#f7fafb)}
.card{width:min(380px,92vw);background:#fff;border-radius:20px;padding:28px;box-shadow:0 20px 60px #2f556025;animation:up .5s ease}
@keyframes up{from{opacity:0;transform:translateY(20px)}}
.card img{display:block;height:46px;margin:0 auto 22px}
.tabs{position:relative;display:grid;grid-template-columns:1fr 1fr;background:#eef3f4;border-radius:12px;padding:4px;margin-bottom:20px}
.tabs button{position:relative;z-index:1;border:0;background:none;padding:10px;font-size:15px;font-weight:600;color:#2f5560;cursor:pointer}
.tabs i{position:absolute;top:4px;bottom:4px;left:4px;width:calc(50% - 4px);background:#fff;border-radius:9px;box-shadow:0 2px 8px #0002;transition:transform .3s cubic-bezier(.4,0,.2,1)}
.reg .tabs i{transform:translateX(100%)}
.field{position:relative;margin-bottom:12px}
input{width:100%;padding:13px 42px 13px 14px;border:1.5px solid #dde6e8;border-radius:12px;font-size:15px;outline:0;transition:border .2s}
input:focus{border-color:#2f5560}
.st{position:absolute;right:11px;top:50%;width:22px;height:22px;margin-top:-11px;border-radius:50%;display:grid;place-items:center;color:#fff;font-size:13px;transform:scale(0);transition:transform .25s}
.st.ok{background:#2ecc71;transform:scale(1)}
.st.no{background:#e74c3c;transform:scale(1)}
.st.load{transform:scale(1);border:2.5px solid #cfd9db;border-top-color:#2f5560;animation:spin .7s linear infinite}
@keyframes spin{to{rotate:360deg}}
.hint{font-size:12.5px;color:#e74c3c;min-height:16px;margin:-4px 0 8px 4px}
.reg-only{display:none}
.reg .reg-only{display:block;animation:up .3s}
.go{width:100%;padding:14px;border:0;border-radius:12px;background:#2f5560;color:#fff;font-size:16px;font-weight:600;cursor:pointer;transition:background .2s,transform .1s}
.go:hover{background:#264650}.go:active{transform:scale(.98)}
</style></head>
<body>
<div class="card" id="card">
  <img src="/static/icon.png" alt="Ramplez">
  <div class="tabs"><i></i>
    <button onclick="mode(false)">Войти</button>
    <button onclick="mode(true)">Зарегистрироваться</button>
  </div>
  <div class="field"><input id="u" placeholder="Юзернейм" autocomplete="username"><span class="st" id="st"></span></div>
  <div class="hint" id="hint"></div>
  <div class="field reg-only"><input id="n" placeholder="Имя (необязательно)"></div>
  <div class="field"><input id="p" type="password" placeholder="Пароль" autocomplete="current-password"></div>
  <div class="hint" id="err"></div>
  <button class="go" id="go">Войти</button>
</div>
<script>
const $=id=>document.getElementById(id);
let reg=false,t;
function mode(r){reg=r;$('card').classList.toggle('reg',r);$('go').textContent=r?'Зарегистрироваться':'Войти';
  $('st').className='st';$('hint').textContent='';$('err').textContent='';if(r&&$('u').value)check();}
$('u').addEventListener('input',()=>{
  $('u').value=$('u').value.toLowerCase().replace(/[^a-z0-9_]/g,'');if(reg)check();});
function check(){
  clearTimeout(t);const q=$('u').value;
  if(!q){$('st').className='st';$('hint').textContent='';return;}
  $('st').className='st load';$('st').textContent='';
  t=setTimeout(async()=>{
    const r=await (await fetch('/api/check?u='+q)).json();
    if(q!==$('u').value)return;
    $('st').className='st '+(r.free?'ok':'no');
    $('st').textContent=r.free?'✓':'✕';
    $('hint').textContent=r.free?'':(r.valid?'Юзернейм занят':'3–20 символов: a-z, 0-9, _');
  },300);
}
$('go').onclick=async()=>{
  $('err').textContent='';
  const r=await fetch(reg?'/api/register':'/api/login',{method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({username:$('u').value,password:$('p').value,name:$('n').value})});
  const d=await r.json();
  if(d.ok)location.href='/';else $('err').textContent=d.error;
};
$('p').addEventListener('keydown',e=>{if(e.key==='Enter')$('go').click();});
</script>
</body></html>
