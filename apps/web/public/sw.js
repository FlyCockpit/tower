/* FlyCockpit Tower PWA Service Worker — silent updates, zero auto-reload, VAPID Web Push */
const OFFLINE_CACHE = "tower-offline-v1";
const OFFLINE_URL = "/offline.html";

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(OFFLINE_CACHE).then((cache) => cache.addAll([OFFLINE_URL, "/icon-192.png"])),
  );
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("fetch", (event) => {
  if (event.request.mode !== "navigate") return;
  event.respondWith(
    fetch(event.request).catch(async () => {
      const cache = await caches.open(OFFLINE_CACHE);
      return (await cache.match(OFFLINE_URL)) || new Response("Offline", { status: 503 });
    }),
  );
});

self.addEventListener("push", (event) => {
  let data = {
    title: "Cockpit Tower",
    body: "",
    url: "/",
    tag: "tower-default",
    badgeCount: undefined,
  };
  if (event.data) {
    try {
      data = { ...data, ...event.data.json() };
    } catch {
      data.body = event.data.text();
    }
  }
  event.waitUntil(
    Promise.all([
      self.registration.showNotification(data.title || "Cockpit Tower", {
        body: data.body,
        icon: "/icon-192.png",
        badge: "/favicon.png",
        tag: data.tag || "tower-default",
        data: { url: data.url || "/" },
      }),
      typeof data.badgeCount === "number" && "setAppBadge" in self.navigator
        ? self.navigator.setAppBadge(data.badgeCount).catch(() => {})
        : Promise.resolve(),
    ]),
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const targetUrl = event.notification.data?.url || "/";
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((clients) => {
      for (const client of clients) {
        if ("focus" in client) {
          client.navigate(targetUrl).catch(() => {});
          return client.focus();
        }
      }
      return self.clients.openWindow(targetUrl);
    }),
  );
});

self.addEventListener("pushsubscriptionchange", (event) => {
  const oldSub = event.oldSubscription;
  if (!oldSub?.options) return;
  event.waitUntil(
    self.registration.pushManager.subscribe(oldSub.options).then((newSub) => {
      const p256dh = newSub.getKey("p256dh");
      const auth = newSub.getKey("auth");
      if (!p256dh || !auth) return;
      const toB64Url = (buf) =>
        btoa(String.fromCharCode(...new Uint8Array(buf)))
          .replace(/\+/g, "-")
          .replace(/\//g, "_")
          .replace(/=+$/, "");
      return fetch("/sw/push-renew", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          endpoint: newSub.endpoint,
          keys: { p256dh: toB64Url(p256dh), auth: toB64Url(auth) },
        }),
      });
    }),
  );
});
