
from sqlalchemy import text
from app.database import engine

try:
    with engine.connect() as connection:
        result = connection.execute(text("SELECT version()"))
        print("DATABASE CONNECTION SUCCESSFUL!")
        print(result.fetchone()[0])

except Exception as error:
    print("DATABASE CONNECTION FAILED!")
    print(error)

