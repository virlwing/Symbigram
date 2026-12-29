// Run with node tools/arm_voice/test_x6_simulator.js. No network or browser required.
const fs = require('node:fs');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const html = fs.readFileSync(__dirname + '/x6_simulator.html', 'utf8');
const trace = html.match(/<script id="data"[^>]*>([\s\S]+?)<\/script>/)[1];
const script = html.match(/<script>([\s\S]+?)<\/script>/)[1];
const ctx = {scale(){},fillText(){},fillRect(){},beginPath(){},moveTo(){},lineTo(){},stroke(){}};
const nodes = {};
for (const [,id] of html.matchAll(/ id="([\w-]+)"/g)) {
    nodes[id] = {addEventListener(){}, classList:{toggle(){}}};
}
nodes.data.textContent = trace;
Object.assign(nodes.chart,{clientWidth:320,clientHeight:195,getContext:()=>ctx});
for (const [id,value] of Object.entries({scenario:0,mhz:434,cpi:3,share:60})) {
    nodes[id].value=nodes[id].defaultValue=value;
}
const env = {document:{getElementById:id=>nodes[id]},window:{addEventListener(){}}};
vm.runInNewContext(script,env);
assert.equal(nodes.load.textContent,'22.1%');
assert.equal(nodes.over.textContent,'0 / 300');
assert.equal(nodes.p95.textContent,'5.98 ms');
assert.equal(nodes.peak.textContent,'Peak 7.19 ms');
assert.equal(env.parseTrace(trace).length,3);
assert.throws(()=>env.parseTrace(trace.replace('result 0','result 20')));
assert.throws(()=>env.parseTrace(trace.replace(/\n\d+ /,'\n')));
for(const [i,load] of ['22.1%','21.8%','23.0%'].entries()) {
    nodes.scenario.value=i;
    env.update();
    assert.equal(nodes.load.textContent,load);
    assert.equal(nodes.over.textContent,'0 / 300');
}
nodes.cpi.value=5;
env.update();
assert.equal(nodes.over.textContent,'5 / 300');
assert.equal(nodes.load.textContent,'38.3%');
nodes.mhz.value=150;
nodes.share.value=10;
env.update();
assert.equal(nodes.over.textContent,'300 / 300');
nodes.reset.onclick();
assert.equal(nodes.over.textContent,'0 / 300');
assert.equal(env.estimate([1000,2000],1,1,10).over,0);
console.log('PASS: X6 trace validation, workload estimates, stress, deadline and reset');
