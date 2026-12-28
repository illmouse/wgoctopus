"""Event-driven FIFO execution over an injected operation manager.

The caller owns recovery, resource ownership, and manager shutdown. Executors
finish all resource cleanup before returning, including after cancellation.
"""

import asyncio

from .operation_manager import TicketNotWaiting


class OperationQueue:
    def __init__(self, manager):
        self.manager = manager

    async def run(self, resource_id, executor, operation_id=None):
        identity = None
        try:
            identity = await self.manager.register(resource_id, operation_id)
            while True:
                version = self.manager.queue_version(resource_id)
                try:
                    claim = await self.manager.start(identity, executor)
                except TicketNotWaiting:
                    # A concurrent cancellation can terminalize the ticket.
                    return await self.manager.wait(identity)
                if claim.acquired:
                    return await self.manager.wait(identity)
                await self.manager.wait_queue_change(resource_id, version)
        except BaseException as original:
            async def cleanup():
                if identity is None:
                    return
                try:
                    await self.manager.cancel(identity)
                except BaseException as cancel_error:
                    try:
                        await self.manager.wait(identity)
                    except BaseException as wait_error:
                        raise cancel_error from wait_error
                    raise
                await self.manager.wait(identity)

            task = asyncio.create_task(cleanup())
            while not task.done():
                try:
                    await asyncio.shield(task)
                except asyncio.CancelledError:
                    pass
                except Exception:
                    break
            try:
                task.result()
            except BaseException as cleanup_error:
                raise cleanup_error from original
            raise
