FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400
WORKDIR /build/frontend
COPY frontend/package*.json ./
RUN npm ci --no-fund --no-audit
COPY frontend/src ./src
COPY frontend/static/js ./static/js
COPY backend/templates ../backend/templates
COPY backend/apps ../backend/apps
RUN npm run build:css
COPY deploy/setup.mjs ./
CMD ["node", "setup.mjs"]
