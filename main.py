from fastapi import FastAPI, HTTPException, Depends, status, Request, Form, Query , Security
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
from sqlalchemy import Column, Integer, String, DateTime, create_engine
from sqlalchemy.orm import sessionmaker, declarative_base, Session
from datetime import datetime, timedelta
from jose import jwt, JWTError
from typing import List ,Optional
import uvicorn
import random
from passlib.context import CryptContext
#First_backend_projkect



SECRET_KEY = "a098faef9a8f8awefawef8a98dfasdfawef09are"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30



oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/token", auto_error=False)

pwd_context = CryptContext(schemes=["bcrypt"], deprecated = "auto")

def verife_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)



#uvicorn main:app --reload
app = FastAPI()
templates = Jinja2Templates(directory="templates")



DATABASE_URL = "sqlite:///./notes1.db"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread":False})
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)
Base = declarative_base()




class NoteDB(Base):
    __tablename__ = "notes"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, index=True)
    content = Column(String)
    created_at = Column(DateTime, default=datetime.utcnow) 

class UserDB(Base):
    __tablename__ = "users" 
    __table_args__ = {"sqlite_autoincrement": True}

    id = Column(Integer , primary_key = True , index = True, autoincrement=True)
    username = Column(String , unique= True , index = True, nullable=False)
    hashed_password = Column(String,nullable=False)


class UserCreate(BaseModel):
    username: str
    password: str

class User(BaseModel):
    id:int
    username:str

    class Config:
        from_attributes = True


Base.metadata.create_all(bind=engine)


class NoteCreate(BaseModel):
    title:str
    content:str

class Note(NoteCreate):
    id:int
    created_at: datetime

    class Config:
        from_attributes = True

class Token(BaseModel):
    access_token: str
    token_type: str

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()




def create_access_token(data:dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp":expire})
    encoded_jwt = jwt.encode(to_encode , SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def authenticate_user(username:str , password: str, db: Session):
    user = db.query(UserDB).filter(UserDB.username == username).first()
    if not user or not verife_password(password, user.hashed_password):
        return None
    return user


def get_current_user(
    request: Request,
    token: Optional[str] = Security(oauth2_scheme),
    db: Session = Depends(get_db)
):
    # Отримуємо токен з куків, якщо немає в заголовку
    cookie_token = request.cookies.get("access_token")
    if cookie_token:
        scheme, _, token_value = cookie_token.partition(" ")
        token = token_value

    if not token:
        raise HTTPException(status_code=401, detail="Не авторизований")

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=404, detail="Користувача не знайдено")

        user = db.query(UserDB).filter(UserDB.username == username).first()
        if user is None:
            raise HTTPException(status_code=404, detail="Користувача не знайдено")
        return user
    except JWTError:
        raise HTTPException(
            status_code=401,
            detail="Невірні облікові дані",
            headers={"WWW-Authenticate": "Bearer"},
        )





#Логіка реєстрації

@app.get("/register-form", response_class=HTMLResponse)
def register_form(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})

@app.post("/register-form")
def register_forms(request: Request, username: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    existing_user = db.query(UserDB).filter(UserDB.username == username).first()
    if existing_user:
        return templates.TemplateResponse("register_error.html", {"request": request, "message": "Користувач з таким ім'ям уже існує"}, status_code=400)

    hashed_password = get_password_hash(password)
    new_user = UserDB(username=username, hashed_password=hashed_password)

    try:
        db.add(new_user)
        db.commit()
        db.refresh(new_user)
    except Exception as e:
        db.rollback()
        print(f"Помилка при реєстрації: {e}")
        return templates.TemplateResponse("register_error.html", {"request": request, "message": "Помилка бази даних. Спробуй ще раз."}, status_code=500)

    access_token = create_access_token(data={"sub": new_user.username})

    response = RedirectResponse(url="/gen", status_code=303)
    response.set_cookie(key="access_token", value=f"Bearer {access_token}", httponly=True)
    return response

@app.post("/register", response_model=User)
def register_user(user:UserCreate,db:Session = Depends(get_db) ):
    existing_user = db.query(UserDB).filter(UserDB.username == user.username).first()
    if existing_user:
        raise HTTPException(status_code=400, detail="Користувач вже існує")
    
    hashed_password = get_password_hash(user.password)
    new_user = UserDB(username=user.username, hashed_password=hashed_password)
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return new_user

#Логіка логіна

@app.post("/login-form")
def login_form(request: Request,username: str = Form(...),password: str = Form(...),db:Session = Depends(get_db)):
    user = db.query(UserDB).filter(UserDB.username == username).first()

    if not user or not verife_password(password, user.hashed_password):
        return templates.TemplateResponse("login_error.html",{"request": request, "message": "Невірне ім'я користувача або пароль"},status_code=401)

    access_token = create_access_token(data={"sub": user.username})

    response = RedirectResponse(url="/gen", status_code=303)
    response.set_cookie(key="access_token", value=f"Bearer {access_token}", httponly=True)
    return response

@app.get("/", response_class=HTMLResponse)
def show_login_form(request:Request):
    return templates.TemplateResponse("autorization.html",{"request":request})

@app.post("/token", response_model=Token)
def login_for_access_token(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = authenticate_user(form_data.username , form_data.password,db)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    access_token = create_access_token(data={"sub":user.username})
    return {"access_token": access_token, "token_type": "bearer"}


@app.get("/gen",response_class = HTMLResponse)
def general_page(request: Request,db:Session = Depends(get_db), user: UserDB = Depends(get_current_user)):
    notes = db.query(NoteDB).order_by(NoteDB.created_at.desc()).all()
    return templates.TemplateResponse("index.html", {
        "request": request,
        "notes": notes,
        "user": user 
    })



@app.post("/notes/form")
def create_note_from_form(title: str = Form(...),content: str = Form(...),db: Session = Depends(get_db),user: UserDB = Depends(get_current_user)):
    try:
        new_note = NoteDB(title=title.strip(), content=content.strip())
        db.add(new_note)
        db.commit()
        db.refresh(new_note)
    except Exception as e:
        db.rollback()  
        print(f"Помилка при збереженні нотатки: {e}")
        raise HTTPException(status_code=500, detail="Не вдалося зберегти нотатку")
    return RedirectResponse(url="/gen", status_code=303)

#  Створити нотатку
@app.post("/notes/",response_model=Note)
def create_note(note:NoteCreate,db:Session = Depends(get_db), username: str = Depends(get_current_user)):
    new_note = NoteDB(title=note.title,content=note.content)
    db.add(new_note)
    db.commit()
    db.refresh(new_note)
    return new_note



# Отримати всі нотатки
@app.get("/notes/", response_model=List[Note])
def get_notes(db:Session = Depends(get_db), username: str = Depends(get_current_user)):
    return db.query(NoteDB).all()


# Отримати нотатку за айді
@app.get("/notes/{note_id:int}",response_model=Note)
def get_note(note_id:int,db:Session = Depends(get_db), username: str = Depends(get_current_user)):
    note =  db.query(NoteDB).filter(NoteDB.id == note_id).first()
    if not note:
        raise HTTPException(status_code=404, detail="Нотатка не знайдено")
    return note


# Оновити нотатку
@app.put("/notes/{note_id}",response_model=Note)
def update_note(note_id:int, update_note: NoteCreate, db:Session = Depends(get_db), username: str = Depends(get_current_user)):
    note =  db.query(NoteDB).filter(NoteDB.id == note_id).first()
    if not note:
        raise HTTPException(status_code=404, detail="Нотатка не знайдено")
    note.title = update_note.title
    note.content = update_note.content
    db.commit()
    db.refresh(note)
    return note


#  Видалити нотатку
@app.delete("/notes/{note_id}")
def delete_note(note_id:int, db:Session = Depends(get_db), username: str = Depends(get_current_user)):
    note =  db.query(NoteDB).filter(NoteDB.id == note_id).first()
    if not note:
        raise HTTPException(status_code=404, detail="Нотатка не знайдено") 
    db.delete(note)
    db.commit()
    return note

#Шукати нотатку
@app.get("/notes/search",response_model=List[Note])
def search_note(query: str = Query(..., min_length=1), db:Session = Depends(get_db), username: str = Depends(get_current_user)):
    return db.query(NoteDB).filter(
        (NoteDB.title.ilike(f"%{query}%")) |
        (NoteDB.content.ilike(f"%{query}%"))
    ).all()
    
        
#Рандом нотатка
tasks = [
    {"id": 1, "title": "Пробігти 10 км на свіжому повітрі."},
    {"id": 2, "title": "Зробити 100 віджимань за день (можна з перервами)."},
    {"id": 3, "title": "Присісти 200 разів упродовж дня."},
    {"id": 4, "title": "Виконати планку 3 хвилини сумарно (по 1 хв 3 рази)."},
    {"id": 5, "title": "Пройти 15 000 кроків протягом дня."},
]
@app.get("/notes/random")
def random_note():
    return random.choice(tasks)


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)