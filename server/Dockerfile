# 중앙 서버 이미지. 빌드까지 이미지 안에서 한다 — 호스트에 JDK 25 가 없어도 된다(클라우드 인스턴스).
# 컨텍스트는 리포 최상단이다: 서버 빌드가 ../proto 를 읽는다. 무엇이 들어가는지는 Dockerfile.dockerignore.
#
#   docker compose -f server/compose.yaml --profile server up -d --build      # 8080 · 9090
#   docker compose -f server/compose.yaml --profile t3micro up -d --build     # 2 vCPU · 1 GiB 로 묶어 8081 · 9091 (부하 측정)

FROM eclipse-temurin:25-jdk AS build
WORKDIR /src/server
COPY server/gradlew server/settings.gradle server/build.gradle ./
COPY server/gradle gradle
# Dependencies first, so a source-only change reuses this layer; the Gradle cache mount keeps downloads across builds.
RUN --mount=type=cache,target=/root/.gradle ./gradlew --no-daemon -q dependencies > /dev/null
COPY proto /src/proto
COPY server/src src
RUN --mount=type=cache,target=/root/.gradle ./gradlew --no-daemon -q bootJar \
 && set -- build/libs/warrant-server-*-SNAPSHOT.jar \
 && [ $# = 1 ] && cp "$1" /warrant-server.jar

FROM eclipse-temurin:25-jre
WORKDIR /app
COPY --from=build /warrant-server.jar /app/warrant-server.jar

# gRPC(Netty)는 힙 밖 직접 버퍼를 쓴다. 기본값이 최대 힙과 같아서, 묶지 않으면 메모리를 제한한 컨테이너
# (t3micro 1 GiB)에서 힙 + 직접 버퍼가 한도를 넘어 OOM 으로 죽는다.
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=60 -XX:MaxDirectMemorySize=128m -XX:+ExitOnOutOfMemoryError"

EXPOSE 8080 9090
# The JRE image (Ubuntu 26.04) has no curl, so the check talks HTTP over bash's /dev/tcp instead of adding a package.
HEALTHCHECK --interval=5s --timeout=3s --retries=30 \
  CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8080 && printf 'GET /actuator/health HTTP/1.0\\r\\n\\r\\n' >&3 && grep -q '\"status\":\"UP\"' <&3"]
ENTRYPOINT ["java", "-jar", "/app/warrant-server.jar"]
