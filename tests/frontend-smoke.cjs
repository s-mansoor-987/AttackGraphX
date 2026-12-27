// Dependency-free DOM-contract smoke test. This is not a browser rendering test.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path=require("node:path");
const root=path.resolve(__dirname,"..");
const html=fs.readFileSync(path.join(root,"static/index.html"),"utf8");
const js=fs.readFileSync(path.join(root,"static/app.js"),"utf8");
const fixture=JSON.parse(fs.readFileSync(path.join(__dirname,"demo-fixture.json"),"utf8"));
class El{
  constructor(tag="div"){this.tagName=tag;this.children=[];this.attrs={};this.textContent="";this.value="";this.dataset={};this.style={};this.classList={add(){},remove(){},toggle(){}};this.checked=false;}
  append(...e){this.children.push(...e)}
  appendChild(e){this.append(e);return e}
  replaceChildren(...e){this.children=e;this.textContent=""}
  setAttribute(k,v){this.attrs[k]=String(v)}
  getAttribute(k){return this.attrs[k]}
  addEventListener(){}
  click(){if(this.onclick)this.onclick()}
  reset(){}
  querySelector(){return new El("button")}
  getBoundingClientRect(){return {width:1000}}
  setPointerCapture(){}
}
const ids=[...html.matchAll(/\bid="([^"]+)"/g)].map(m=>m[1]);
assert.equal(new Set(ids).size,ids.length,"duplicate HTML IDs");
const elements=Object.fromEntries(ids.map(x=>[x,new El()]));
const document={
 getElementById:id=>elements[id]||null,
 createElement:tag=>new El(tag),
 createElementNS:(ns,tag)=>new El(tag),
 querySelectorAll:selector=>selector==="[data-rank]"?elements.paths.children.flatMap(row=>row.children.at(-1).children).filter(e=>e.dataset.rank):[],
 querySelector:()=>new El()
};
const context=vm.createContext({document,console,fetch:async()=>({ok:false,json:async()=>({detail:"Please sign in"})}),setTimeout});
vm.runInContext(js,context);
const render=vm.runInContext("render",context);
const graph=vm.runInContext("graph",context);
const zoomGraph=vm.runInContext("zoomGraph",context);
render(fixture);
assert.equal(elements.nHosts.textContent,3);
assert.equal(elements.riskCvss.textContent,"10/10");
assert.equal(elements.paths.children.length,9);
assert.equal(elements.serviceRows.children.length,7);
assert.equal(elements.cveRows.children.length,2);
assert.match(elements.threatStatus.textContent,/synthetic_fixture/);
assert.equal(elements.recommendations.children.length,6);
const paths=()=>elements.networkGraph.children.filter(e=>e.tagName==="path");
assert(paths().some(e=>e.attrs["marker-end"]==="url(#criticalArrow)"));
elements.paths.children[2].children.at(-1).children[0].onclick();
assert.match(elements.selectedPath.textContent,/Selected path #3/);
let before=elements.networkGraph.attrs.viewBox;
zoomGraph(.8);
assert.notEqual(elements.networkGraph.attrs.viewBox,before);
elements.resetGraph.onclick();
assert.equal(elements.networkGraph.attrs.viewBox,before);
elements.allPaths.onclick();
assert(!paths().some(e=>e.attrs["marker-end"]==="url(#criticalArrow)"));
render({hosts:[],findings:[],paths:[],nodes:[],edges:[],risk:0,mode:""});
assert.equal(elements.paths.children.length,1);
assert.equal(elements.riskCvss.textContent,"Not assessed");
console.log("Frontend DOM-contract smoke test passed: demo cards, tables, graph highlight, selection, zoom/reset, empty state.");
