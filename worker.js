const headers={'Access-Control-Allow-Origin':'https://dec16pjh.github.io','Access-Control-Allow-Headers':'content-type','Access-Control-Allow-Methods':'POST, OPTIONS','Access-Control-Max-Age':'86400','Cache-Control':'no-store'};
const reply=(data,status=200)=>Response.json(data,{status,headers});
const bytes=s=>new TextEncoder().encode(s);
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
const digest=async s=>hex(await crypto.subtle.digest('SHA-256',bytes(s)));
const random=()=>crypto.randomUUID().replaceAll('-','');
async function hash(p,s){
  const k=await crypto.subtle.importKey('raw',bytes(p),'PBKDF2',false,['deriveBits']);
  return hex(await crypto.subtle.deriveBits({name:'PBKDF2',salt:bytes(s),iterations:100000,hash:'SHA-256'},k,256));
}
let ready=false;
export default {async fetch(req,{DB}){
  if(req.method==='OPTIONS')return new Response(null,{headers});
  if(req.method!=='POST')return reply({service:'Moyo'});
  if(req.headers.get('Origin')!==headers['Access-Control-Allow-Origin']||req.headers.get('Content-Type')!=='application/json'||Number(req.headers.get('Content-Length'))>7050000)return reply({},403);
  try{
    const query=(s,...v)=>DB.prepare(s).bind(...v);
    if(!ready){
      await DB.batch([
        'CREATE TABLE IF NOT EXISTS admins(uid TEXT PRIMARY KEY REFERENCES accounts(uid))',
        'CREATE TABLE IF NOT EXISTS accounts(uid TEXT PRIMARY KEY,salt TEXT,h TEXT)',
        'CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,uid TEXT,expires INTEGER)',
        'CREATE TABLE IF NOT EXISTS rooms(id TEXT PRIMARY KEY,title TEXT,invite TEXT UNIQUE)',
        'CREATE TABLE IF NOT EXISTS members(uid TEXT,rid TEXT,PRIMARY KEY(uid,rid))',
        'CREATE TABLE IF NOT EXISTS posts(id INTEGER PRIMARY KEY,rid TEXT,uid TEXT,body TEXT,ts INTEGER)',
        'CREATE TABLE IF NOT EXISTS attachments(fid TEXT PRIMARY KEY,rid TEXT NOT NULL,name TEXT NOT NULL,size INTEGER NOT NULL)',
        'CREATE TABLE IF NOT EXISTS attachment_parts(fid TEXT,part INTEGER,data TEXT NOT NULL,PRIMARY KEY(fid,part))',
        'CREATE TABLE IF NOT EXISTS post_files(post_id INTEGER PRIMARY KEY,fid TEXT UNIQUE)',
        'CREATE INDEX IF NOT EXISTS timeline ON posts(rid,id)',
        'CREATE TABLE IF NOT EXISTS limits(k TEXT PRIMARY KEY,n INTEGER,until INTEGER)'
      ].map(s=>DB.prepare(s)));
      ready=true;
    }
    const {op,uid,p,token,rid,invite,body,after,file,fid}=await req.json(),now=Date.now();
    const err=(error,status=400)=>reply({error},status);
    async function limit(key,ms,max){
      const row=await query('INSERT INTO limits VALUES(?,1,?) ON CONFLICT(k) DO UPDATE SET n=CASE WHEN until<=? THEN 1 ELSE n+1 END, until=CASE WHEN until<=? THEN excluded.until ELSE until END RETURNING n',key,now+ms,now,now).first();
      return row.n>max;
    }
    const slow=()=>err('요청이 많습니다. 잠시 후 다시 시도해 주세요.',429);
    if(op==='directory'){
      return reply({titles:(await query('SELECT title FROM rooms ORDER BY rowid DESC').all()).results.map(r=>r.title)});
    }
    if(op==='login'||op==='signup'){
      if(typeof uid!=='string'||!/^[a-z0-9가-힣_-]{3,24}$/.test(uid)||typeof p!=='string'||!/^([a-f0-9]{64})$/.test(p))return err('아이디 형식을 확인하세요.');
      if(await limit('ip'+await digest(req.headers.get('CF-Connecting-IP')||''),300000,30)||await limit('id'+uid,300000,12))return slow();
      const row=await query('SELECT * FROM accounts WHERE uid=?',uid).first();
      const salt=row?.salt||random(),h=await hash(p,salt);
      if(op==='signup'){
        if(!(await query('INSERT OR IGNORE INTO accounts VALUES(?,?,?)',uid,salt,h).run()).meta.changes)return err('이미 사용 중인 아이디입니다.');
      }else if(!row||row.h!==h)return err('아이디 또는 비밀번호를 확인하세요.');
      const key=random()+random();
      await DB.batch([query('DELETE FROM sessions WHERE expires<=?',now),query('DELETE FROM limits WHERE until<=?',now),query('INSERT INTO sessions VALUES(?,?,?)',await digest(key),uid,now+86400000)]);
      return reply({token:key});
    }
    const key=await digest(String(token)),user=(await query('SELECT uid FROM sessions WHERE token=? AND expires>?',key,now).first())?.uid;
    if(!user)return err('다시 로그인해 주세요.',401);
    if(op==='logout'){await query('DELETE FROM sessions WHERE token=?',key).run();return reply({})}
    if(op==='admin'||op==='list'){
      const admin=!!await query('SELECT 1 FROM admins WHERE uid=?',user).first();
      if(op==='admin'){
        if(!admin)return err('관리자만 조회할 수 있습니다.',403);
        return reply({users:(await query('SELECT uid FROM accounts ORDER BY uid').all()).results.map(r=>r.uid)});
      }
      return reply({user,admin,rooms:(await query('SELECT id,title FROM rooms JOIN members ON id=rid WHERE uid=? ORDER BY members.rowid DESC',user).all()).results});
    }
    if(op==='create'||op==='join'){
      if(await limit('rooms'+user,60000,10))return slow();
      let id=random(),batch=[];
      if(op==='create'){
        if(typeof body!=='string'||!body.trim()||body.length>40)return err('방 이름을 확인하세요.');
        batch.push(query('INSERT INTO rooms VALUES(?,?,?)',id,body.trim(),random()));
      }else{
        id=(await query('SELECT id FROM rooms WHERE invite=?',String(invite)).first())?.id;
        if(!id)return err('초대 링크를 확인하세요.');
      }
      batch.push(query('INSERT OR IGNORE INTO members VALUES(?,?)',user,id));
      await DB.batch(batch);return reply({id});
    }
    const room=await query('SELECT invite FROM rooms JOIN members ON rooms.id=members.rid WHERE uid=? AND rid=?',user,String(rid)).first();
    if(!room)return err('참여 권한이 없습니다.',403);
    if(op==='download'){
      if(typeof fid!=='string'||!await query('SELECT 1 FROM attachments WHERE fid=? AND rid=?',fid,rid).first())return err('첨부파일을 찾을 수 없습니다.',404);
      if(await limit('download'+user,60000,30))return slow();
      const parts=await query('SELECT data FROM attachment_parts WHERE fid=? ORDER BY part',fid).all();
      return reply({data:parts.results.map(x=>x.data).join('')});
    }
    if(op==='upload'){
      if(typeof body!=='string'||body.length>2000||typeof file?.name!=='string'||file.name.length>180||/[\\/\x00-\x1f\u202a-\u202e\u2066-\u2069]/.test(file.name)||
        !/^.+\.(png|jpe?g|gif|webp|heic|pdf|txt|csv|docx?|xlsx?|pptx?|hwp|hwpx|zip|mp3|m4a|mp4|mov)$/i.test(file.name))return err('지원하지 않는 파일명 또는 형식입니다.');
      const data=file.data;
      if(typeof data!=='string'||!data.length||data.length%4||data.length>6990508||/[^A-Za-z0-9+/]/.test(data.replace(/={1,2}$/, '')))return err('첨부파일을 확인하세요.');
      const size=data.length*3/4-(data.endsWith('==')?2:data.endsWith('=')?1:0);
      if(size>5242880)return err('파일은 5MB까지 보낼 수 있습니다.');
      if(await limit('files'+user,60000,6))return slow();
      const id=random(),batch=[query('INSERT INTO attachments VALUES(?,?,?,?)',id,rid,file.name,size)];
      for(let i=0;i<data.length;i+=524288)batch.push(query('INSERT INTO attachment_parts VALUES(?,?,?)',id,i,data.slice(i,i+524288)));
      batch.push(query('INSERT INTO posts(rid,uid,body,ts) VALUES(?,?,?,?)',rid,user,body.trim(),now),
        query('INSERT INTO post_files(post_id,fid) SELECT MAX(id),? FROM posts WHERE rid=?',id,rid));
      await DB.batch(batch);
      return reply({fid:id});
    }
    if(op==='send'){
      if(typeof body!=='string'||!body.trim()||body.length>2000)return err('메시지는 1~2,000자로 입력하세요.');
      if(await limit('send'+user,10000,15))return slow();
      await query('INSERT INTO posts(rid,uid,body,ts) VALUES(?,?,?,?)',rid,user,body.trim(),now).run();
      return reply({});
    }
    if(op==='read'){
      const next=Number.isSafeInteger(after)&&after>0;
      const rows=(await query('SELECT p.id,p.uid,p.body,p.ts,a.fid,a.name,a.size FROM posts p LEFT JOIN post_files f ON f.post_id=p.id LEFT JOIN attachments a ON a.fid=f.fid AND a.rid=p.rid WHERE p.rid=? AND p.id>? ORDER BY id '+(next?'ASC':'DESC')+' LIMIT 100',rid,next?after:0).all()).results;
      return reply({invite:room.invite,posts:next?rows:rows.reverse()});
    }
    return err('요청을 확인하세요.');
  }catch{return reply({error:'서버에 연결할 수 없습니다. 잠시 후 다시 시도하세요.'},500)}
}};
