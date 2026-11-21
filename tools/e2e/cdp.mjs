import { writeFile } from 'node:fs/promises';

export class Browser {
  constructor(socket) {
    this.socket = socket;
    this.nextId = 0;
    this.pending = new Map();
    this.events = [];
    socket.addEventListener('message', event => {
      const message = JSON.parse(String(event.data));
      if (!message.id) { this.events.push(message); return; }
      const request = this.pending.get(message.id);
      this.pending.delete(message.id);
      if (message.error) request?.reject(new Error(JSON.stringify(message.error)));
      else request?.resolve(message.result);
    });
    socket.addEventListener('close', () => {
      for (const request of this.pending.values()) request.reject(new Error('Browser connection closed'));
      this.pending.clear();
    });
  }
  static async connect(endpoint = 'http://127.0.0.1:9233') {
    const tabs = await (await fetch(`${endpoint}/json/list`)).json();
    const socket = new WebSocket(tabs.find(tab => tab.type === 'page').webSocketDebuggerUrl);
    await new Promise((resolve, reject) => { socket.addEventListener('open',resolve,{once:true}); socket.addEventListener('error',reject,{once:true}); });
    const browser = new Browser(socket);
    await Promise.all(['Page.enable','Runtime.enable','Network.enable','Log.enable'].map(method => browser.send(method)));
    return browser;
  }
  send(method,params={}) {
    const id=++this.nextId;
    return new Promise((resolve,reject)=>{this.pending.set(id,{resolve,reject});this.socket.send(JSON.stringify({id,method,params}));});
  }
  async evaluate(expression) {
    const result=await this.send('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});
    if(result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description||result.exceptionDetails.text);
    return result.result.value;
  }
  async wait(expression,timeout=30000) {
    const started=Date.now();
    while(Date.now()-started<timeout) { if(await this.evaluate(expression)) return; await new Promise(resolve=>setTimeout(resolve,150)); }
    throw new Error(`Timed out waiting for ${expression}`);
  }
  async screenshot(path) {const result=await this.send('Page.captureScreenshot',{format:'png',captureBeyondViewport:false});await writeFile(path,Buffer.from(result.data,'base64'));}
  close(){this.socket.close();}
}
