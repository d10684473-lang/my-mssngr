const CACHE='ramplez-shell-v3';
const SHELL=['/static/offline.html','/static/icon.svg','/static/icon-192.png','/static/manifest.json'];
self.addEventListener('install',event=>{
  event.waitUntil(caches.open(CACHE).then(c=>c.addAll(SHELL)).then(()=>self.skipWaiting()));
});
self.addEventListener('activate',event=>{
  event.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k.startsWith('ramplez-shell-')&&k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim()));
});
self.addEventListener('fetch',event=>{
  const req=event.request;
  if(req.method!=='GET')return;
  const url=new URL(req.url);
  if(url.origin!==location.origin)return;
  // страницы: сеть, а при отсутствии связи — понятная офлайн-страница (личные данные и /api не кэшируются)
  if(req.mode==='navigate'){
    event.respondWith(fetch(req).catch(()=>caches.match('/static/offline.html')));
    return;
  }
  // статические ресурсы: из кэша сразу, в фоне обновляются
  if(url.pathname.startsWith('/static/')){
    event.respondWith(caches.open(CACHE).then(cache=>cache.match(req).then(hit=>{
      const net=fetch(req).then(res=>{if(res&&res.ok)cache.put(req,res.clone());return res}).catch(()=>hit);
      return hit||net;
    })));
  }
});
self.addEventListener('push',event=>{
  let data={title:'Ramplez',body:'Новое уведомление',url:'/'};
  try{if(event.data)data={...data,...event.data.json()}}catch(e){}
  event.waitUntil(self.registration.showNotification(data.title||'Ramplez',{
    body:data.body||'Новое уведомление',
    icon:'/static/icon.svg',
    badge:'/static/icon.svg',
    data:{url:data.url||'/'}
  }));
});
self.addEventListener('notificationclick',event=>{
  event.notification.close();
  const url=event.notification.data&&event.notification.data.url||'/';
  event.waitUntil(clients.matchAll({type:'window',includeUncontrolled:true}).then(list=>{
    for(const client of list){if('focus' in client){client.navigate(url);return client.focus()}}
    return clients.openWindow(url);
  }));
});