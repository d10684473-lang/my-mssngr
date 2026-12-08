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
