from pathlib import Path
root=Path(__file__).resolve().parent/'after'
import csv, json, html
from collections import Counter
read=lambda name:json.loads((root/(name+'.json')).read_text(encoding='utf-8-sig'))
ranks=['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN']
records={}
def add(scope,pkg,ver,ident,sev,title,fix,place,link,aliases=''):
 k=scope,pkg,ver,ident
 if k not in records:records[k]=[sev,scope,pkg,ver,ident,title,fix or 'Not listed',set(),link,aliases]
 row=records[k];row[7].add(place)
 if ranks.index(sev)<ranks.index(row[0]): row[0]=sev
for res in read('osv')['results']:
 place=res['source']['path'].split('/')[2]
 for item in res['packages']:
  p=item['package']
  for g in item.get('groups',[]):
   vs=[v for v in item['vulnerabilities'] if v['id'] in g['ids']]
   v=next((v for v in vs if v.get('summary')),vs[0])
   title=v.get('summary') or v['details'].splitlines()[0][:170]
   score=float(g['max_severity'] or -1)
   sev=next(label for n,label in zip([9,7,4,0,-1],ranks) if score>=n)
   fixed=sorted({e['fixed'] for vv in vs for a in vv['affected'] if a['package']['name'].lower()==p['name'].lower() for rr in a.get('ranges',[]) for e in rr['events'] if 'fixed' in e})
   ident=next((i for i in g['aliases'] if i.startswith('CVE-')),v['id'])
   add(p['ecosystem'],p['name'],p['version'],ident,sev,title,', '.join(fixed),place,'https://osv.dev/vulnerability/'+v['id'],', '.join(g['aliases']))
for src in ['go','web','celery_beat','celery_worker','osv_refresh','db','redis','scanner_broker','ai_service']:
 for res in read(src)['Results']:
  for v in res.get('Vulnerabilities',[]):
   add('Go' if src=='go' else res['Type'],v['PkgName'],v['InstalledVersion'],v['VulnerabilityID'],v['Severity'],v.get('Title',v['VulnerabilityID']),v.get('FixedVersion'),res['Target'] if src=='go' else src,v.get('PrimaryURL',''))
rows=sorted(records.values(),key=lambda r:(ranks.index(r[0]),r[1],r[2],r[4]))
for r in rows:r[7]=', '.join(sorted(r[7]))
headers=['Severity','Source','Package','Installed','Advisory','Summary','Fix versions reported','Locations','Reference','OSV aliases']
with (root/'findings.csv').open('w',encoding='utf-8-sig',newline='') as f:
 w=csv.writer(f);w.writerow(headers)
 for row in rows:w.writerow([("'" if str(x).startswith(('=','+','-','@')) else '')+str(x) for x in row])
print(len(rows),len(set(r[4] for r in rows)),Counter(r[0] for r in rows))
for scope in sorted({r[1] for r in rows}):
 rr=[r for r in rows if r[1]==scope]
 print(scope,len(rr),Counter(r[0] for r in rr),len(set(r[4] for r in rr)))
print([(r[2],r[4],r[6]) for r in rows if r[0]=='CRITICAL'])
print(Counter(r[2] for r in rows if r[1] in ('npm','PyPI')))
print('fixes',Counter(r[0] for r in rows if r[6]!='Not listed'))
with (root.parent/'findings.csv').open(encoding='utf-8-sig') as handle:
    old=list(csv.DictReader(handle))
before={r['Advisory'] for r in old}
now={r[4] for r in rows}
print('Absent, retained, new', len(before-now),len(now&before),len(now-before))
with (root/'changes.csv').open('w',encoding='utf-8-sig',newline='') as f:
    w=csv.writer(f)
    w.writerow(['Advisory','Status','Before matches','Current matches'])
    b=Counter(r['Advisory'] for r in old)
    n=Counter(r[4] for r in rows)
    for ident in sorted(before|now):
        status='New match' if ident not in before else 'Still detected' if ident in now else 'No longer detected'
        w.writerow([ident,status,b[ident],n[ident]])
esc=html.escape
page=f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>VibeShield | Dependency recheck</title>
<style>body{{font:16px/1.5 system-ui;background:#f2f6fa;color:#172f42;margin:3vw}}main{{max-width:1450px;margin:auto}}
section{{padding:20px;background:white;border-radius:12px;margin:15px 0}}h1{{margin:0}}b,a{{color:#08615c}}small{{color:#455973}}
table{{width:100%;border-collapse:collapse}}th,td{{text-align:left;font-size:14px;padding:10px;vertical-align:top;min-width:84px;border-bottom:1px solid #d4dee4;overflow-wrap:anywhere}}th{{position:sticky;top:0;background:#123447;color:white}}tr:nth-child(even){{background:#f5f9fb}}
input,select,button{{background:white;font:inherit;padding:8px;border-radius:5px;border:1px solid #99afbd;margin:4px}}
.scroll{{max-height:70vh;overflow:auto}}.scroll td:nth-child(4){{min-width:225px}}.CRITICAL,.HIGH{{color:#a12720;font-weight:600}}</style>
<main><small>VIBESHIELD AI &nbsp; / &nbsp; DEPENDENCY RECHECK &nbsp; / &nbsp; {esc(read('web')['CreatedAt'][:10])}</small>
<h1>{len(now):,} advisory IDs remain</h1>
<p>{len(before-now):,} previous IDs no longer detected · {len(now&before):,} retained · {len(now-before):,} newly detected</p>
<section><table><tr><th>Package matches</th><th>Before</th><th>After</th><th>Fix version listed</th></tr>"""
for severity in ranks+['ALL']:
    rr=[r for r in rows if severity in ('ALL',r[0])]
    oldcount=sum(severity in ('ALL',r['Severity']) for r in old)
    page+=f"<tr><td>{severity}</td><td>{oldcount:,}</td><td>{len(rr):,}</td><td>{sum(r[6]!='Not listed' for r in rr):,}</td></tr>"
page+="""</table><p>Counts merge repeated locations for each advisory, package, version and ecosystem. OSV aliases are grouped. OS packages may share the same source. A detected version does not establish runtime exposure. Fixes are advisory-specific and can refer to different release branches.</p>
<p><a href="findings.csv">All current findings</a> · <a href="changes.csv">Advisory changes</a> · <a href="../report.html">Baseline report</a></p></section>
<section><h2>Remaining findings</h2>
<input type="search" id="query" placeholder="Service, advisory or package" aria-label="Search findings"><select id="level" aria-label="Severity"><option value="">All severities</option>"""
page+=''.join('<option>'+x+'</option>' for x in ranks)+"""</select>
<select id="state" aria-label="Change"><option value="">All changes</option><option>Retained</option><option>New</option></select>
<label><input type=checkbox id=fix>Fix listed</label><p id=count></p><div class=scroll><table><thead><tr><th>Severity</th><th>Package</th><th>Advisory</th><th>Summary</th><th>Reported fixes</th><th>Locations</th></tr></thead><tbody>"""
for row in rows:
    sev,source,pkg,v,ident,title,fix,location,url,other=map(esc,row)
    state='Retained' if row[4] in before else 'New'
    link=f'<a href="{url}" rel="noreferrer">{ident}</a>' if url.startswith('https://') else ident
    page+=f'<tr data-state="{state}" data-fix="{int(fix!="Not listed")}"><td class="{sev}">{sev}<br><small>{state}</small></td><td>{pkg}<br>{v}<br><small>{source}</small></td><td>{link}<br><small>{other}</small></td><td>{title}</td><td>{fix}</td><td>{location}</td></tr>'
page+="""</tbody></table></div></section>
<p>The scan covers installed Python packages in six services and two local environments, eight CDN library versions, the npm lockfile, package records in eight container filesystems and Go modules in Gitleaks and OSV-Scanner. Separately compiled components, OS hosts, models, the full contents of native wheels and vendored JavaScript were not exhaustively analyzed. No exploit tests were performed.</p></main>
<script>
const byId=id=>document.getElementById(id);
const rows=Array.from(document.querySelectorAll('tbody tr[data-state]'));
function filter(){let n=0;for(const r of rows){
 r.hidden=!!((byId('level').value&&byId('level').value!==r.cells[0].className)||(byId('state').value&&byId('state').value!==r.dataset.state)||(byId('fix').checked&&r.dataset.fix==='0')||!r.textContent.toLowerCase().includes(byId('query').value.toLowerCase()));if(!r.hidden)n++}
 byId('count').textContent=n+' matches'}
document.addEventListener('input',filter);filter()
</script></html>"""
assert page.count('<tr data-state=')==len(rows)
(root/'report.html').write_text(page,encoding='utf8')
