'use strict';
// Independent labels are assigned in fixture construction, not inferred from engine output.
const {dedupe}=require('./engine/dedupe');
const {parseImport}=require('./engine/importer');
const {scoreFinding}=require('./engine/score');
const {performance}=require('node:perf_hooks');
function base(i){return {title:`Synthetic finding ${i}`,cve:`CVE-2024-${1000+i}`,cvss:5,asset:`web-${i}`,assetCriticality:'medium',scanner:'Synthetic',firstSeen:'2026-10-01',internetFacing:false};}
function confusion(expected,actual){let tp=0,tn=0,fp=0,fn=0;expected.forEach((x,i)=>{const y=actual[i];if(x&&y)tp++;else if(!x&&!y)tn++;else if(!x&&y)fp++;else fn++;});return {cases:expected.length,tp,tn,fp,fn,accuracy:(tp+tn)/expected.length,precision:tp/(tp+fp),recall:tp/(tp+fn)};}
const existing=Array.from({length:50},(_,i)=>({...base(i),id:`E-${i}`}));
const incoming=Array.from({length:100},(_,i)=>({...base(i),label:i<50}));
const duplicates=dedupe(incoming,existing).duplicates;const flagged=new Set(duplicates.map(x=>x.finding));
const validation=Array.from({length:100},(_,i)=>{const f=base(i);if(i<25)f.cvss=99;else if(i<50)f.title='';return f;});
const validationActual=validation.map(x=>parseImport(JSON.stringify([x]),'json').errors.length>0);
const scoreCases=[{cvss:0,assetCriticality:'low',internetFacing:false,expected:'Low'}, {cvss:5,assetCriticality:'medium',internetFacing:false,expected:'Medium'}, {cvss:5,assetCriticality:'high',internetFacing:true,expected:'High'}, {cvss:10,assetCriticality:'critical',internetFacing:true,expected:'Critical'}, {cvss:10,assetCriticality:'high',internetFacing:false,expected:'Critical'}, {cvss:5,assetCriticality:'low',internetFacing:true,expected:'Medium'}];
const scoreActual=scoreCases.map(c=>scoreFinding(c).priority);
const data=Array.from({length:1000},(_,i)=>base(i));const payload=JSON.stringify(data);
const times=[];for(let i=0;i<12;i++){const t=performance.now();const rows=parseImport(payload,'json').valid;dedupe(rows,[]).unique.forEach(f=>scoreFinding(f));const ms=performance.now()-t;if(i>=2)times.push(ms);}
times.sort((a,b)=>a-b);
console.log(JSON.stringify({scope:'Synthetic fixtures only; positive = duplicate or invalid row',deduplication:confusion(incoming.map(x=>x.label),incoming.map(x=>flagged.has(x))),validation:confusion(validation.map((_,i)=>i<50),validationActual),priorityCoverage:{classesCovered:4,totalClasses:4,correct:scoreCases.filter((c,i)=>c.expected===scoreActual[i]).length,total:scoreCases.length,expected:scoreCases.map(c=>c.expected),actual:scoreActual},latency:{operation:'JSON parse + deduplication + score, 1000 rows',runs:times.length,medianMs:(times[4]+times[5])/2,minMs:times[0],maxMs:times.at(-1)}},null,2));
