# Forwards webhook deliveries from a smee.io channel to the API. Never built.
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts
USER node
# The channel address is a secret: whoever knows it can read and send deliveries. It is read from
# a file, and then shows in this container's own process list, because the client takes it as an
# argument. Without an address the client would open a new public channel, so that stops here.
ENTRYPOINT ["/bin/sh", "-c", "url=$(cat /run/secrets/smee_url) && [ -n \"$url\" ] && exec node node_modules/smee-client/bin/smee.js --url \"$url\" --target http://api:8080/webhooks/github"]
