// Serialized in-memory transaction mock. Production uses Durable Object storage.transaction.
export function transactionStorage(map=new Map()){
 let tail=Promise.resolve();
 const storage={get:async k=>map.get(k),put:async(k,v)=>{map.set(k,v)},delete:async k=>{map.delete(k)}};
 storage.transaction=fn=>{const result=tail.then(()=>fn(storage));tail=result.catch(()=>{});return result};
 return storage;
}
