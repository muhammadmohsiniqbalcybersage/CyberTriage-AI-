import os, sqlite3, secrets, hashlib, io
from pathlib import Path
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, abort, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
ROOT=Path(__file__).resolve().parents[1]
app=Flask(__name__,template_folder=str(ROOT/'frontend/templates'),static_folder=str(ROOT/'frontend/static'))
(ROOT/'storage').mkdir(exist_ok=True)
key=ROOT/'storage/.secret'
if not key.exists(): key.write_text(secrets.token_hex(32))
app.secret_key=os.environ.get('SECRET_KEY',key.read_text()); app.config.update(MAX_CONTENT_LENGTH=8*1024*1024,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Lax')
ROLES=['user','command','investigator','collector','responder','compliance','admin']
CATS=['Phishing','Online harassment','Identity theft','Financial fraud','Account compromise','Other']
FLAGS=['Ongoing threats','Financial loss','Continuing account access','Risk to personal safety']
CHECKS=[['URLs','Email headers','Screenshots'],['Messages','Profile URLs','Timestamps'],['Impersonating profiles','Screenshots','Account notices'],['Transaction references','Receipts','Timestamps'],['Login alerts','Account activity','Timestamps'],['Screenshots','URLs','Timestamps']]
STATUS=['Received','Under review','Referred','Closed']
def db():
 c=sqlite3.connect(ROOT/'storage/cases.db'); c.row_factory=sqlite3.Row; return c
with db() as c:
 c.executescript('''CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, password TEXT, role TEXT); CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, owner TEXT, title TEXT, description TEXT, platform TEXT, category TEXT, flags TEXT, priority TEXT, available TEXT, status TEXT, assigned TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP); CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY, case_id TEXT, actor TEXT, note TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP); CREATE TABLE IF NOT EXISTS evidence(id INTEGER PRIMARY KEY, case_id TEXT, actor TEXT, filename TEXT, digest TEXT, payload BLOB, created TEXT DEFAULT CURRENT_TIMESTAMP);''')
 for r in ROLES: c.execute('INSERT OR IGNORE INTO users VALUES(?,?,?)',(r,generate_password_hash('DemoOnly!2026'),r))
def log(c,i,n): c.execute('INSERT INTO history(case_id,actor,note) VALUES(?,?,?)',(i,session.get('name','system'),n))
def role(): return session.get('role')
def guard(*roles):
 def deco(f):
  @wraps(f)
  def inner(*a,**k):
   if not role(): return redirect(url_for('login'))
   if roles and role() not in roles: abort(403)
   return f(*a,**k)
  return inner
 return deco
@app.before_request
def csrf():
 if 'csrf' not in session: session['csrf']=secrets.token_hex(24)
 if request.method=='POST' and not secrets.compare_digest(request.form.get('csrf',''),session['csrf']): abort(400)
@app.context_processor
def ctx(): return dict(role=role(),roles=ROLES,cats=CATS,flags=FLAGS,statuses=STATUS)
def getcase(c,i):
 x=c.execute('SELECT * FROM cases WHERE id=?',(i,)).fetchone()
 if not x: abort(404)
 if role()=='user' and x['owner']!=session['name']: abort(403)
 if role() in ['investigator','collector','responder'] and x['assigned']!=role(): abort(403)
 return x
def classify(t):
 from sklearn.feature_extraction.text import TfidfVectorizer
 from sklearn.naive_bayes import MultinomialNB
 from sklearn.pipeline import make_pipeline
 examples=[['fake login link email phishing','suspicious email password link','spoofed website credential request'],['threatening messages harassment','online bullying abusive messages','stalking threats social media'],['fake profile impersonation identity','someone used my identity','stolen personal identity documents'],['money stolen payment fraud','bank transaction scam','fake investment financial loss'],['hacked account login access','password changed unauthorized login','account takeover recovery'],['unknown incident spam','unusual website issue','other cyber complaint']]
 model=make_pipeline(TfidfVectorizer(),MultinomialNB()); model.fit([s for g in examples for s in g],[cat for cat,g in zip(CATS,examples) for s in g]); return model.predict([t])[0]
def priority(fs): return 'Critical' if FLAGS[3] in fs else 'High' if FLAGS[0] in fs or FLAGS[2] in fs else 'Medium' if FLAGS[1] in fs else 'Low'
@app.route('/')
def home(): return render_template('home.html')
@app.route('/login',methods=['GET','POST'])
def login():
 error=''
 if request.method=='POST':
  with db() as c: u=c.execute('SELECT * FROM users WHERE name=?',(request.form['name'],)).fetchone()
  if u and check_password_hash(u['password'],request.form['password']):
   session.clear(); session.update(name=u['name'],role=u['role'],csrf=secrets.token_hex(24)); return redirect(url_for('dashboard'))
  error='Invalid credentials'
 return render_template('login.html',error=error)
@app.post('/logout')
def logout(): session.clear(); return redirect('/')
@app.route('/dashboard')
@guard()
def dashboard():
 q=request.args.get('q',''); cat=request.args.get('category',''); st=request.args.get('status',''); sql='SELECT * FROM cases WHERE 1=1'; p=[]
 if role()=='user': sql+=' AND owner=?'; p.append(session['name'])
 if role() in ['investigator','collector','responder']: sql+=' AND assigned=?'; p.append(role())
 with db() as c: rows=c.execute(sql+' ORDER BY created DESC',p).fetchall()
 filtered=[x for x in rows if q.lower() in (x['id']+' '+x['title']).lower() and (not cat or x['category']==cat) and (not st or x['status']==st)]
 return render_template('dashboard.html',rows=filtered,counts={s:sum(x['status']==s for x in rows) for s in STATUS},categories={s:sum(x['category']==s for x in rows) for s in CATS})
@app.route('/new',methods=['GET','POST'])
@guard('user','command','admin')
def new():
 if request.method=='POST':
  f=request.form; fs=[x for x in FLAGS if x in f.getlist('flags')]; cat=f.get('category'); cat=cat if cat in CATS else classify(f['title']+' '+f['description']); i='CT-'+secrets.token_hex(8).upper()
  with db() as c:
   c.execute('INSERT INTO cases(id,owner,title,description,platform,category,flags,priority,available,status,assigned) VALUES(?,?,?,?,?,?,?,?,?,?,?)',(i,session['name'],f['title'],f['description'],f['platform'],cat,'|'.join(fs),priority(fs),f.get('available','No'),'Received','')); log(c,i,'Complaint registered; human review required')
  return redirect(url_for('detail',i=i))
 return render_template('new.html')
@app.route('/case/<i>')
@guard()
def detail(i):
 with db() as c:
  x=getcase(c,i); h=c.execute('SELECT * FROM history WHERE case_id=? ORDER BY id DESC',(i,)).fetchall(); e=c.execute('SELECT id,filename,digest,actor,created FROM evidence WHERE case_id=?',(i,)).fetchall()
 return render_template('case.html',x=x,h=h,e=e,checklist=CHECKS[CATS.index(x['category'])])
@app.post('/case/<i>/update')
@guard('command','admin','compliance','investigator','collector','responder')
def update(i):
 with db() as c:
  x=getcase(c,i); note=request.form.get('note','').strip(); st=request.form.get('status',x['status']); assigned=request.form.get('assigned',x['assigned']);
  if role() not in ['command','admin']: st=x['status']; assigned=x['assigned']
  if st not in STATUS or assigned not in ['','investigator','collector','responder']: abort(400)
  if not note: abort(400)
  c.execute('UPDATE cases SET status=?,assigned=? WHERE id=?',(st,assigned,i)); log(c,i,f'{x["status"]} → {st}; assigned: {assigned or "none"}; {note}')
 return redirect(url_for('detail',i=i))
@app.post('/case/<i>/edit')
@guard('user','command','admin')
def edit(i):
 with db() as c:
  x=getcase(c,i)
  if role()=='user' and x['status']!='Received': abort(403)
  f=request.form; cat=f.get('category'); fs=[v for v in FLAGS if v in f.getlist('flags')]
  if cat not in CATS: abort(400)
  c.execute('UPDATE cases SET title=?,description=?,platform=?,category=?,flags=?,priority=?,available=? WHERE id=?',(f['title'],f['description'],f['platform'],cat,'|'.join(fs),priority(fs),f.get('available','No'),i)); log(c,i,'Complaint edited')
 return redirect(url_for('detail',i=i))
@app.post('/case/<i>/delete')
@guard('admin')
def delete(i):
 with db() as c:
  getcase(c,i)
  for table in ['history','evidence']: c.execute(f'DELETE FROM {table} WHERE case_id=?',(i,))
  c.execute('DELETE FROM cases WHERE id=?',(i,))
 return redirect(url_for('dashboard'))
@app.post('/case/<i>/evidence')
@guard('collector','investigator','responder','command','admin')
def evidence(i):
 f=request.files.get('file')
 if not f or not f.filename: abort(400)
 data=f.read(); digest=hashlib.sha256(data).hexdigest()
 with db() as c:
  getcase(c,i); c.execute('INSERT INTO evidence(case_id,actor,filename,digest,payload) VALUES(?,?,?,?,?)',(i,session['name'],secure_filename(f.filename),digest,data)); log(c,i,'Evidence uploaded: '+digest)
 return redirect(url_for('detail',i=i))
@app.route('/case/<i>/report')
@guard()
def report(i):
 from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer
 from reportlab.lib.styles import getSampleStyleSheet
 from xml.sax.saxutils import escape
 with db() as c: x=getcase(c,i)
 b=io.BytesIO(); styles=getSampleStyleSheet(); story=[Paragraph('CyberTriage AI | Preliminary report',styles['Title'])]
 for k,v in [('Reference',i),('Date',x['created']),('Summary',x['description']),('Category',x['category']),('Priority',x['priority']),('Triage flags',x['flags'] or 'None selected'),('Evidence checklist',', '.join(CHECKS[CATS.index(x['category'])])),('Status',x['status']),('Disclaimer','Fictional prototype. Human review required.')]: story.extend([Paragraph(escape(k+': '+str(v)),styles['BodyText']),Spacer(1,12)])
 SimpleDocTemplate(b).build(story); b.seek(0); return send_file(b,mimetype='application/pdf',as_attachment=True,download_name=i+'.pdf')
@app.route('/track-complaint',methods=['GET','POST'])
def track():
 result=None
 if request.method=='POST':
  with db() as c: x=c.execute('SELECT status FROM cases WHERE id=?',(request.form['id'].strip(),)).fetchone()
  result=x['status'] if x else 'Reference not found'
 return render_template('track.html',result=result)
@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(413)
@app.errorhandler(500)
def error(e): return render_template('error.html',error=e),e.code
if __name__=='__main__': app.run(host='127.0.0.1',port=5000)
