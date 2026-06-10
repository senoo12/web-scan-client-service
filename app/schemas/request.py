# schemas/request.py

from pydantic import BaseModel, HttpUrl

class ScanRequest(BaseModel):
    url: HttpUrl