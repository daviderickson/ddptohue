ARG BUILD_FROM
FROM $BUILD_FROM

ARG DDPTOHUE_VERSION
RUN apk add --no-cache openjdk21-jre python3 curl \
    && mkdir -p /app \
    && curl -fsSL \
       "https://github.com/daviderickson/ddptohue/releases/download/v${DDPTOHUE_VERSION}/ddptohue-${DDPTOHUE_VERSION}-jar-with-dependencies.jar" \
       -o /app/ddptohue.jar

COPY server.py /server.py
COPY run.sh /run.sh
RUN chmod +x /run.sh

CMD ["/run.sh"]
