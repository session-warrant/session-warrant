# 중앙 서버를 EC2 에 — Actions 배포

`main` 에 `server/` · `proto/` 가 바뀌면 `.github/workflows/server-deploy.yml` 이 **테스트 → 이미지(GHCR) → EC2 교체** 를 한다.
EC2 에는 SSH 로 들어가지 않는다 — Actions 가 AWS OIDC 역할로 `ssm send-command` 만 보낸다. 비밀(CA 키 · 서버 인증서 ·
영장 서명 키 · DB 암호 · 로그인 계정)은 **EC2 에만** 있다. GitHub 에는 인스턴스 id · 역할 ARN 같은 이름만 둔다.

```
push main ─▶ test(gradle build) ─▶ image(ghcr.io/session-warrant/session-warrant-server:<sha>) ─▶ deploy(SSM)
                                                                                                   │
EC2 /opt/session-warrant:  compose.yaml(이 커밋 것) · .env(IMAGE_TAG=<sha>) · pki/ ─ docker compose up -d --wait
```

## 처음 한 번

### 1. EC2

- 메모리 **2 GiB 이상**(서버 1 GiB 제한 + PostgreSQL). 1 GiB(t3.micro)에서는 읽기가 겹치면 무너진다(`bench/serverload`).
  t3.micro 로 갈 때는 `.env` 에 `SERVER_MEMORY=640m`(힙 ≈ 384 MiB) + 스왑 2 GiB:
  `sudo dd if=/dev/zero of=/swapfile bs=1M count=2048 && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile`
  `echo '/swapfile none swap defaults 0 0' | sudo tee -a /etc/fstab`. 실습 노드 몇 대 수준이다 — 대시보드에서 넓은 구간을 읽으면 느려진다.
- **SSM 에이전트**(Amazon Linux · Ubuntu 공식 AMI 에 들어 있다) + 인스턴스 프로파일에 `AmazonSSMManagedInstanceCore`.
  콘솔 Systems Manager → Fleet Manager 에 인스턴스가 보이면 된다.
- 보안 그룹: **9090** 은 노드들에게, **8080** 은 HTTPS 가 붙기 전까지 **내 IP 로만**(로그인이 평문 Basic · 쿠키다). 22 는 필요 없다.
- 공인 주소는 바뀌지 않게 Elastic IP(또는 도메인). 노드 인증서 검증과 등록 토큰의 설치 한 줄이 이 이름을 쓴다.
- Docker + compose 플러그인:
  ```sh
  # Amazon Linux 2023 (compose 플러그인이 저장소에 없다)
  sudo dnf install -y docker && sudo systemctl enable --now docker      # 이미 깔려 있으면 enable --now 만
  sudo mkdir -p /usr/libexec/docker/cli-plugins
  sudo curl -fsSL "https://github.com/docker/compose/releases/latest/download/docker-compose-linux-$(uname -m)" \
       -o /usr/libexec/docker/cli-plugins/docker-compose && sudo chmod +x /usr/libexec/docker/cli-plugins/docker-compose
  # Ubuntu 24.04
  sudo apt-get install -y docker.io docker-compose-v2
  ```

### 2. 인증서 · .env (맥 → EC2)

```sh
# 맥: 서버 인증서 SAN 에 EC2 공인 이름을 더한다. 로컬 개발 이름도 같이 넣어야 bootRun · VM 이 계속 붙는다
deploy/pki/pki.sh server <공인 DNS 또는 IP> localhost 127.0.0.1 host.lima.internal
# EC2 로 4개 (ca.key 가 서버로 간다 — 등록 토큰으로 노드 인증서를 서버가 서명하기 위해서다)
#   /opt/session-warrant/pki/{ca.pem,ca.key,server.pem,server.key}   키는 0600
#   /opt/session-warrant/.env    ← deploy/ec2/env.example 를 채워서, 0600
```

SSM 세션(`aws ssm start-session --target <id>`)이나 콘솔의 Session Manager 로 붙어 파일을 둔다.

### 3. AWS — GitHub OIDC 와 배포 역할

IAM → ID 공급자 → `token.actions.githubusercontent.com`(대상 `sts.amazonaws.com`) 을 한 번 만들고, 역할 하나:

신뢰 정책 — **이 저장소의 `production` 환경**에서 돈 작업만 이 역할을 맡는다. 이 저장소는 GitHub 의 불변 subject 를 쓰므로
`sub` 에 이름과 함께 조직 · 저장소 **id** 가 들어간다(이름만 적으면 `Not authorized to perform sts:AssumeRoleWithWebIdentity`).
저장소 이름이 바뀌거나 같은 이름으로 다시 만들어져도 이 역할을 못 맡는다. 앞부분은
`gh api repos/session-warrant/session-warrant/actions/oidc/customization/sub` 의 `sub_claim_prefix` 그대로다:
```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "arn:aws:iam::<계정>:oidc-provider/token.actions.githubusercontent.com" },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringEquals": {
        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
        "token.actions.githubusercontent.com:sub": "repo:session-warrant@332513561/session-warrant@1351475814:environment:production"
      }
    }
  }]
}
```
권한 — 그 인스턴스에 셸 명령 보내기와 결과 읽기만:
```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow", "Action": "ssm:SendCommand",
      "Resource": [ "arn:aws:ec2:<리전>:<계정>:instance/<인스턴스 id>",
                    "arn:aws:ssm:<리전>::document/AWS-RunShellScript" ] },
    { "Effect": "Allow", "Action": "ssm:GetCommandInvocation", "Resource": "*" }
  ]
}
```

### 4. GitHub

- Settings → Environments → `production` (원하면 배포 전 승인자 지정)
- Settings → Secrets and variables → Actions → **Variables**: `AWS_REGION` · `AWS_DEPLOY_ROLE_ARN` · `EC2_INSTANCE_ID` ·
  `EC2_ARCH`(`arm64` | `amd64`) · `SERVER_URL`(선택, `http://<공인 이름>:8080`)
- 첫 이미지가 올라간 뒤 패키지 `session-warrant-server` 를 **Public** 으로(Packages → 설정 → Change visibility). 조직이 공개 패키지를
  막아 두었으면 먼저 조직 Settings → Packages → Package creation 에서 Public 을 허용한다. 비공개인 채로 두면 첫 배포가
  `docker compose pull` 에서 `unauthorized` 로 멈춘다. 이미지에 비밀은 없다
  (`server/Dockerfile.dockerignore` 가 허용 목록) — Public 이면 EC2 가 로그인 없이 받는다.

변수가 없으면 워크플로는 이미지까지만 만들고 배포를 건너뛴다. 수동 실행은 Actions → server-deploy → Run workflow.

## 되돌리기

EC2 에서 `.env` 의 `IMAGE_TAG` 를 이전 sha 로 고치고 `docker compose up -d`. 이미지 태그는 커밋 sha 그대로다.
DB 는 앞으로만 간다(Flyway) — 마이그레이션이 들어간 커밋 앞으로 되돌리면 서버가 `validate` 에서 멈춘다.

## 계정

대시보드 회원가입(이메일 · 비밀번호)으로 만든다. 관리자 셀프 가입은 `.env` 의 `WARRANT_DEV_SIGNUP_ADMIN=false` 로 끄고,
관리자는 설정 계정 `WARRANT_DEV_ACCOUNTS_<n>_{EMAIL,PASSWORD}` 로 둔다. 역할(`_ROLES_0=REQUESTER` 등)을 안 적으면 신청 · 승인 · 감사 셋 다 받는다.
**자기 신청 · 자기 키는 자기가 승인하지 못하므로 관리자는 둘 이상.** `.env` 를 고친 뒤 `sudo docker compose up -d`.

## 대시보드 (S3 + CloudFront)

별도 저장소 `session-warrant-web`(React). 그쪽 `main` 머지 → 빌드 → S3 업로드 → CloudFront 무효화(그 저장소 README).
CloudFront 는 기본 경로를 S3(OAC)로, **`/api/*` 를 이 서버 `:8080`** 으로 넘긴다(캐시 끔 · 쿠키 · 헤더 전달).
화면과 API 가 같은 주소라 로그인 쿠키가 그대로 통하고, 승인 큐 · 영장 · SSH 키 · 감사 기록이 SSE
(`/api/changes/stream` · `/api/audit/stream`)로 새로고침 없이 따라간다. 노드 등록 한 줄은 사이드바 「노드 추가」가 준다.

## 2026-12-11 첫 배포

t3.micro · AL2023 · ap-northeast-2. 첫 실행은 위 두 가지(신뢰 정책 `sub`, 비공개 패키지)에 차례로 걸렸고, 고친 뒤 실패한 deploy 만 다시
돌려 성공 — 이미지 `…:eae743a`, health UP, 서버 330 MiB / 640 MiB, PostgreSQL 51 MiB.

## 남은 것

- **HTTPS.** 8080 이 평문이다. 도메인이 생기면 Caddy 를 같은 compose 에 붙인다(대시보드 정적 파일 + `/api` 프록시).
- **DB 백업.** 볼륨 `warrant-pg` 하나뿐이다. EBS 스냅샷 정책을 건다.
