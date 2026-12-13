import uuid

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_storage_service
from app.db.models import User
from app.db.session import get_db
from app.schemas.contract import ContractListResponse, ContractResponse
from app.services.contract_service import (
    create_contract_from_upload,
    delete_owned_contract,
    get_owned_contract,
    list_owned_contracts,
)
from app.services.storage_service import StorageService

router = APIRouter(prefix="/contracts", tags=["contracts"])


@router.post("/upload", response_model=ContractResponse, status_code=status.HTTP_201_CREATED)
async def upload_contract(
    request: Request,
    file: UploadFile = File(...),
    name: str | None = Form(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: StorageService = Depends(get_storage_service),
) -> ContractResponse:
    """Upload, validate, hash, and store a Solidity smart contract."""
    raw_bytes = await file.read()
    contract = create_contract_from_upload(
        db,
        owner=current_user,
        raw_filename=file.filename,
        raw_bytes=raw_bytes,
        contract_name=name,
        storage=storage,
        ip_address=request.client.host if request.client else None,
    )
    return ContractResponse.model_validate(contract)


@router.get("", response_model=ContractListResponse)
def list_contracts(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ContractListResponse:
    """List contracts owned by the authenticated user."""
    items, total = list_owned_contracts(db, owner=current_user, limit=limit, offset=offset)
    return ContractListResponse(
        items=[ContractResponse.model_validate(item) for item in items],
        total=total,
    )


@router.get("/{contract_id}", response_model=ContractResponse)
def get_contract(
    contract_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ContractResponse:
    """Get metadata for an owned contract."""
    contract = get_owned_contract(db, contract_id=contract_id, owner=current_user)
    return ContractResponse.model_validate(contract)


@router.delete("/{contract_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_contract(
    contract_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: StorageService = Depends(get_storage_service),
) -> None:
    """Delete an owned contract, subject to on-chain retention rules."""
    delete_owned_contract(
        db,
        contract_id=contract_id,
        owner=current_user,
        storage=storage,
        ip_address=request.client.host if request.client else None,
    )
