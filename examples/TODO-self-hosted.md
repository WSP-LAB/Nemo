# Self-hosted Docker 배포 TODO

- [ ] `.env`에 유효한 `LANGSMITH_API_KEY` 설정 (부팅 시 라이선스 검증용)
- [ ] `.venv/bin/langgraph build -t a2a-agent:latest`
- [ ] `docker compose up -d` (postgres, redis, langgraph-api)
- [ ] `docker compose ps`로 langgraph-api 컨테이너 Up 상태 확인
- [ ] `curl http://127.0.0.1:8123/ok` 로 헬스체크
- [ ] `curl -X POST http://127.0.0.1:8123/assistants/search -d '{}'` 로 assistant UUID 확인
- [ ] `curl "http://127.0.0.1:8123/.well-known/agent-card.json?assistant_id=<uuid>"` 로 A2A agent card 확인
- [ ] `curl -X POST http://127.0.0.1:8123/a2a/<uuid>` 로 `message/send` 테스트
