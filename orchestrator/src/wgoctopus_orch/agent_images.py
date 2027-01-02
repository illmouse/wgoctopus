"""Validated, orchestrator-owned archives for agent image delivery."""
import gzip
import hashlib
import re
import uuid
import zlib
from pathlib import Path

from sqlalchemy import select

from .models import AgentImage, Node, ProvisionJob
from .provision import ProvisionError

MAX_UPLOAD_BYTES = 1024 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 4 * 1024 * 1024 * 1024
IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
DIGEST_REF_RE = re.compile(r"^[A-Za-z0-9._/:+-]+@sha256:[0-9a-f]{64}$")


def image_json(item):
    return {
        "id": item.id, "image_ref": item.image_ref, "expected_image_id": item.expected_image_id,
        "version": item.version, "sha256": item.sha256, "size": item.size,
        "active": item.active, "created_at": item.created_at,
    }


async def save_upload(session, upload, settings, *, version, image_ref, expected_image_id):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", version or ""):
        raise ValueError("version must be 1-128 letters, digits, dots, underscores, pluses or hyphens")
    if not image_ref or len(image_ref) > 512 or any(char.isspace() for char in image_ref):
        raise ValueError("image_ref must be a non-empty image reference")
    if not IMAGE_ID_RE.fullmatch(expected_image_id or ""):
        raise ValueError("expected_image_id must be a sha256 image ID")
    root = Path(settings.agent_image_store_dir).expanduser().resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    root.chmod(0o700)
    image_id = str(uuid.uuid4())
    destination = root / f"{image_id}.tar.gz"
    temporary = root / f".{image_id}.upload"
    digest, size = hashlib.sha256(), 0
    try:
        with temporary.open("xb") as target:
            while chunk := await upload.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_UPLOAD_BYTES:
                    raise ValueError("image archive exceeds the 1 GiB upload limit")
                digest.update(chunk)
                target.write(chunk)
        with temporary.open("rb") as source:
            magic = source.read(2)
        if size < 2 or magic != b"\x1f\x8b":
            raise ValueError("image archive must be gzip-compressed docker save output")
        unpacked = 0
        try:
            with gzip.open(temporary, "rb") as source:
                while chunk := source.read(1024 * 1024):
                    unpacked += len(chunk)
                    if unpacked > MAX_UNCOMPRESSED_BYTES:
                        raise ValueError("uncompressed image archive exceeds the 4 GiB limit")
        except (OSError, EOFError, zlib.error) as exc:
            raise ValueError("image archive is not a valid gzip stream") from exc
        temporary.chmod(0o600)
        temporary.replace(destination)
        item = AgentImage(
            id=image_id, filename=destination.name, image_ref=image_ref,
            expected_image_id=expected_image_id, version=version,
            sha256=digest.hexdigest(), size=size,
            active=session.query(AgentImage).count() == 0,
        )
        session.add(item)
        return item
    except BaseException:
        temporary.unlink(missing_ok=True)
        destination.unlink(missing_ok=True)
        raise
    finally:
        await upload.close()


def image_path(item, settings):
    root = Path(settings.agent_image_store_dir).expanduser().resolve()
    path = (root / item.filename).resolve()
    if path.parent != root or not path.is_file():
        raise ProvisionError("stored agent image archive is missing")
    return path


def is_in_use(session, image_id):
    jobs = session.scalars(select(ProvisionJob).where(
        ProvisionJob.state.in_(("queued", "running"))
    ))
    if any((job.options or {}).get("agent_image_id") == image_id for job in jobs):
        return True
    return any((node.provision_options or {}).get("agent_image_id") == image_id
               for node in session.scalars(select(Node)))


def resolve_delivery_options(session, options, settings):
    options = dict(options)
    if options.get("method") == "systemd":
        return options
    explicit_mode = options.get("delivery_mode")
    if explicit_mode not in (None, "pull", "push"):
        raise ProvisionError("delivery_mode must be pull or push")
    mode = explicit_mode or ("push" if options.get("image_archive") else settings.agent_delivery_mode)
    options["delivery_mode"] = mode
    if mode == "push":
        image_id = options.get("agent_image_id")
        if image_id:
            item = session.get(AgentImage, image_id)
            if item is None:
                raise ProvisionError("unknown stored agent image")
        elif not options.get("image_archive"):
            item = session.query(AgentImage).filter_by(active=True).first()
        else:
            item = None
        if item:
            options["image"] = item.image_ref
            options["image_archive"] = str(image_path(item, settings))
            options["expected_image_id"] = item.expected_image_id
            options["agent_version"] = item.version
        elif not options.get("image_archive"):
            raise ProvisionError("push mode requires an uploaded agent image")
    elif options.get("image_digest"):
        if not DIGEST_REF_RE.fullmatch(options["image_digest"]):
            raise ProvisionError("image_digest must be repository@sha256:<64 lowercase hex>")
        options["image"] = options["image_digest"]
    return options
