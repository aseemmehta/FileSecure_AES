FROM nginx:1.27-alpine

# Static FileSecure site (no build step). Serves on port 80.
COPY index.html privacy.html /usr/share/nginx/html/
COPY app /usr/share/nginx/html/app
COPY assets /usr/share/nginx/html/assets
COPY src /usr/share/nginx/html/src
COPY vendor /usr/share/nginx/html/vendor

EXPOSE 80
