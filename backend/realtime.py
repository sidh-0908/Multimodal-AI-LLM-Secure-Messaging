"""Account-scoped change notifications for the existing single-process API.

SQLite remains the source of truth. Connections catch up through normal HTTP
snapshots after every reconnect; socket queues never carry analysis payloads.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
import threading

from fastapi import HTTPException, WebSocket, WebSocketDisconnect

from backend.auth import get_user_for_token


@dataclass(eq=False)
class Subscription:
    user_id: int
    loop: asyncio.AbstractEventLoop
    queue: asyncio.Queue


class RealtimeHub:
    def __init__(self):
        self._lock = threading.Lock()
        self._subscriptions: dict[int, set[Subscription]] = {}

    def subscribe(self, user_id: int) -> Subscription:
        subscriber = Subscription(user_id, asyncio.get_running_loop(), asyncio.Queue(maxsize=256))
        with self._lock:
            self._subscriptions.setdefault(user_id, set()).add(subscriber)
        return subscriber

    def unsubscribe(self, subscriber: Subscription):
        with self._lock:
            subscribers = self._subscriptions.get(subscriber.user_id)
            if subscribers is not None:
                subscribers.discard(subscriber)
                if not subscribers:
                    self._subscriptions.pop(subscriber.user_id, None)

    @staticmethod
    def _enqueue(subscriber: Subscription, event: dict):
        try:
            subscriber.queue.put_nowait(event)
        except asyncio.QueueFull:
            # A slow browser must reconnect and resync, rather than silently
            # dropping committed messages or growing memory without a bound.
            while not subscriber.queue.empty():
                subscriber.queue.get_nowait()
            subscriber.queue.put_nowait({"type": "resync.required"})

    def publish(self, user_ids, event: dict):
        with self._lock:
            targets = [subscriber for user_id in set(user_ids)
                       for subscriber in self._subscriptions.get(user_id, ())]
        for subscriber in targets:
            try:
                subscriber.loop.call_soon_threadsafe(self._enqueue, subscriber, dict(event))
            except RuntimeError:
                self.unsubscribe(subscriber)

    @property
    def connection_count(self):
        with self._lock:
            return sum(len(items) for items in self._subscriptions.values())


hub = RealtimeHub()


async def messaging_socket(websocket: WebSocket):
    await websocket.accept()
    subscriber = None
    tasks = []
    try:
        try:
            authentication = await asyncio.wait_for(websocket.receive_json(), timeout=5)
            token = authentication.get("token") if isinstance(authentication, dict) else None
            if authentication.get("type") != "authenticate" or not isinstance(token, str):
                raise HTTPException(401)
            principal = await asyncio.to_thread(get_user_for_token, token)
        except (HTTPException, ValueError, TypeError, AttributeError, asyncio.TimeoutError):
            await websocket.close(code=4401)
            return
        subscriber = hub.subscribe(principal["user_id"])
        await websocket.send_json({"type": "ready"})

        async def receive():
            while True:
                message = await websocket.receive_json()
                if not isinstance(message, dict):
                    await websocket.close(code=1003)
                    return
                if message.get("type") == "ping":
                    # Revalidate idle sessions as well as busy connections.
                    await asyncio.to_thread(get_user_for_token, token)
                    hub._enqueue(subscriber, {"type": "pong"})

        async def send():
            while True:
                try:
                    event = await asyncio.wait_for(subscriber.queue.get(), timeout=25)
                except asyncio.TimeoutError:
                    await asyncio.to_thread(get_user_for_token, token)
                    event = {"type": "ping"}
                if event["type"] == "resync.required":
                    await websocket.close(code=1013)
                    return
                await websocket.send_json(event)

        tasks = [asyncio.create_task(receive()), asyncio.create_task(send())]
        completed, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in completed:
            task.result()
    except HTTPException:
        await websocket.close(code=4401)
    except (WebSocketDisconnect, RuntimeError, ValueError):
        pass
    finally:
        if subscriber is not None:
            hub.unsubscribe(subscriber)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
