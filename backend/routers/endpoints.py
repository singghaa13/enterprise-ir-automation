from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import List
import models, schemas, auth
from database import get_db

router = APIRouter(
    prefix="/endpoints",
    tags=["endpoints"],
    # Endpoints hold WinRM credentials, so every route needs a signed-in user.
    dependencies=[Depends(auth.get_current_user)],
)

@router.post("/", response_model=schemas.Endpoint)
def create_endpoint(endpoint: schemas.EndpointCreate, db: Session = Depends(get_db)):
    db_endpoint = db.query(models.Endpoint).filter(models.Endpoint.hostname == endpoint.hostname).first()
    if db_endpoint:
        raise HTTPException(status_code=400, detail="Hostname already registered")
    new_endpoint = models.Endpoint(**endpoint.dict())
    db.add(new_endpoint)
    db.commit()
    db.refresh(new_endpoint)
    return new_endpoint

@router.get("/", response_model=List[schemas.Endpoint])
def read_endpoints(skip: int = 0, limit: int = 100, db: Session = Depends(get_db)):
    endpoints = db.query(models.Endpoint).order_by(models.Endpoint.id).offset(skip).limit(limit).all()
    return endpoints

@router.delete("/{endpoint_id}")
def delete_endpoint(endpoint_id: int, db: Session = Depends(get_db)):
    endpoint = db.query(models.Endpoint).filter(models.Endpoint.id == endpoint_id).first()
    if not endpoint:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    db.delete(endpoint)
    db.commit()
    return {"detail": "Endpoint deleted"}
