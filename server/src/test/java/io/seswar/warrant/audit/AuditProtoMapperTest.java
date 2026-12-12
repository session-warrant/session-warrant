package io.seswar.warrant.audit;

import io.seswar.warrant.audit.store.AuditEvent;
import io.seswar.warrant.audit.store.AuditEventType;
import io.seswar.warrant.audit.store.EventGap;
import io.seswar.warrant.audit.store.UnwarrantedSession;
import io.seswar.warrant.audit.store.Verdict;
import io.seswar.warrant.audit.store.WarrantedSession;
import io.seswar.warrant.warrant.store.WarrantMode;
import com.google.protobuf.ByteString;
import io.seswar.warrant.audit.AuditIngestService.Batch;
import io.seswar.warrant.node.NodeRegistry.Report;
import io.seswar.warrant.proto.AgentProtos.AuditBatch;
import io.seswar.warrant.proto.AgentProtos.NodeHello;
import io.seswar.warrant.proto.AuditProtos;
import io.seswar.warrant.proto.AuditProtos.ConnectEvent;
import io.seswar.warrant.proto.AuditProtos.ExecEvent;
import io.seswar.warrant.proto.AuditProtos.FileRef;
import io.seswar.warrant.proto.AuditProtos.ForkEvent;
import io.seswar.warrant.proto.AuditProtos.GapReport;
import io.seswar.warrant.proto.AuditProtos.Hook;
import io.seswar.warrant.proto.AuditProtos.Origin;
import io.seswar.warrant.proto.AuditProtos.ProcessIdentity;
import io.seswar.warrant.proto.AuditProtos.TagSource;
import io.seswar.warrant.proto.AuditProtos.UnwarrantedSessionEvent;
import io.seswar.warrant.proto.AuditProtos.WarrantedSessionEvent;
import io.seswar.warrant.proto.AuditProtos.WriteAggregate;
import io.seswar.warrant.proto.WarrantProtos.Mode;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

// Pure conversion, no Spring or DB. Each test pins one rule of proto → entity.
class AuditProtoMapperTest {

    static final UUID NODE = UUID.fromString("00000000-0000-0000-0000-00000000000a");
    static final long EPOCH = 42;
    static final Instant T = Instant.parse("2026-10-20T00:00:00.123456789Z");
    static final long T_NS = T.getEpochSecond() * 1_000_000_000L + T.getNano();

    private static AuditProtos.AuditEvent.Builder base(long seq) {
        return AuditProtos.AuditEvent.newBuilder()
                .setNodeSeq(seq).setWallTsUnixNs(T_NS)
                .setHook(Hook.HOOK_BPRM_CHECK_SECURITY).setVerdict(AuditProtos.Verdict.VERDICT_ALLOW)
                .setMode(Mode.MODE_OBSERVE).setOrigin(Origin.ORIGIN_LSM).setTagSource(TagSource.TAG_CGROUP)
                .setWarrantId(7).setSubjectId(3)
                .setProcess(ProcessIdentity.newBuilder().setPid(101).setTgid(100).setUid(1000).setCgroupId(7594));
    }

    private static AuditProtos.AuditEvent unwarranted(long seq) {
        return AuditProtos.AuditEvent.newBuilder()
                .setNodeSeq(seq).setWallTsUnixNs(T_NS)
                .setHook(Hook.HOOK_AGENT).setVerdict(AuditProtos.Verdict.VERDICT_ALLOW)
                .setOrigin(Origin.ORIGIN_AGENT).setTagSource(TagSource.TAG_NONE)
                .setUnwarrantedSession(UnwarrantedSessionEvent.newBuilder()
                        .setLoginAccount("ec2-user").setSourceAddress("10.0.0.5").setCgroupId(7594)
                        .setSessionId("c1").setReason(UnwarrantedSessionEvent.Reason.REASON_NO_KEY))
                .build();
    }

    private static Batch map(AuditProtos.AuditEvent... events) {
        AuditBatch.Builder b = AuditBatch.newBuilder().setSeqEpoch(EPOCH);
        for (AuditProtos.AuditEvent e : events) {
            b.addEvents(e);
        }
        return AuditProtoMapper.toBatch(NODE, b.build());
    }

    private static AuditEvent only(AuditProtos.AuditEvent e) {
        return map(e).events().getFirst();
    }

    @Test
    void 감사기록의_공통_정보가_그대로_옮겨진다() {
        AuditEvent e = only(base(5).setExec(ExecEvent.getDefaultInstance()).build());

        assertThat(e.getNodeId()).isEqualTo(NODE);
        assertThat(e.getSeqEpoch()).isEqualTo(EPOCH);
        assertThat(e.getNodeSeq()).isEqualTo(5);
        assertThat(e.getOccurredAt()).isEqualTo(T);  // 나노초까지
        assertThat(e.getWarrantId()).isEqualTo(7);
        assertThat(e.getKernelSubjectId()).isEqualTo(3);
        assertThat(e.getVerdict()).isEqualTo(Verdict.ALLOW);
        assertThat(e.getMode()).isEqualTo(WarrantMode.OBSERVE);
        assertThat(e.getOrigin()).isEqualTo(AuditEvent.Origin.LSM);
        assertThat(e.getTagSource()).isEqualTo(AuditEvent.TagSource.CGROUP);
        assertThat(e.getPid()).isEqualTo(100L);  // 유저 공간의 PID 는 tgid
        assertThat(e.getUid()).isEqualTo(1000);
        assertThat(e.getCgroupId()).isEqualTo(7594L);
    }

    // 경로는 참고 정보다. 실행 · 쓰기는 파일 경로 그대로, 생성 · 삭제는 디렉터리 경로 + 이름으로 남는다.
    @Test
    void 노드가_붙인_경로가_사람이_읽는_경로로_남는다() {
        AuditEvent exec = only(base(1).setExec(ExecEvent.newBuilder()
                .setFile(FileRef.newBuilder().setDev(1).setIno(2).setPath("/usr/bin/id"))).build());
        assertThat(exec.getResolvedPath()).isEqualTo("/usr/bin/id");

        AuditEvent create = only(base(2).setHook(Hook.HOOK_INODE_CREATE).setInodeMutate(AuditProtos.InodeMutateEvent.newBuilder()
                .setDir(FileRef.newBuilder().setDev(1).setIno(3).setPath("/tmp")).setName("sw-denied.txt")).build());
        assertThat(create.getResolvedPath()).isEqualTo("/tmp/sw-denied.txt");

        AuditEvent atRoot = only(base(3).setHook(Hook.HOOK_INODE_CREATE).setInodeMutate(AuditProtos.InodeMutateEvent.newBuilder()
                .setDir(FileRef.newBuilder().setDev(1).setIno(3).setPath("/")).setName("x")).build());
        assertThat(atRoot.getResolvedPath()).isEqualTo("/x");

        AuditEvent old = only(base(4).setHook(Hook.HOOK_INODE_CREATE).setInodeMutate(AuditProtos.InodeMutateEvent.newBuilder()
                .setDir(FileRef.newBuilder().setDev(1).setIno(3))).build());
        assertThat(old.getResolvedPath()).isNull();  // 경로를 싣지 않는 옛 노드
    }

    // 기록 종류(EXEC · INODE_MUTATE …)만으로는 unlink 인지 rename 인지, 자기보호의 어느 훅인지 모른다. 훅 번호를 그대로 남긴다.
    // 프로세스 이름은 잘리고 위조 가능한 참고 정보지만, 화면에서 무엇이 일어났는지 읽는 첫 단서다.
    @Test
    void 훅_번호와_프로세스_이름도_남는다() {
        AuditEvent e = only(base(1).setHook(Hook.HOOK_INODE_RENAME)
                .setProcess(ProcessIdentity.newBuilder().setTgid(100).setComm("touch"))
                .setInodeMutate(AuditProtos.InodeMutateEvent.getDefaultInstance()).build());

        assertThat(e.getHook()).isEqualTo((short) Hook.HOOK_INODE_RENAME_VALUE);
        assertThat(e.getComm()).isEqualTo("touch");
    }

    @Test
    void 기록_종류는_담긴_내용으로_정해진다() {
        assertThat(only(base(1).setExec(ExecEvent.getDefaultInstance()).build()).getType())
                .isEqualTo(AuditEventType.EXEC);
        assertThat(only(base(1).setConnect(ConnectEvent.getDefaultInstance()).build()).getType())
                .isEqualTo(AuditEventType.CONNECT);
        assertThat(only(base(1).setFork(ForkEvent.getDefaultInstance()).build()).getType())
                .isEqualTo(AuditEventType.FORK);
        assertThat(only(unwarranted(1)).getType()).isEqualTo(AuditEventType.UNWARRANTED_SESSION);
    }

    @Test
    void 실행_기록에는_실제로_실행된_파일과_명령줄이_남는다() {
        AuditEvent e = only(base(1).setExec(ExecEvent.newBuilder()
                .setFile(FileRef.newBuilder().setDev(0xF000_0001).setIno(1_234_567).setPath("/usr/bin/true"))
                .setArgv("true --flag")).build());

        assertThat(e.getDeviceId()).isEqualTo(0xF000_0001L);  // fixed32 는 부호 없는 u32
        assertThat(e.getInode()).isEqualTo(1_234_567L);
        assertThat(e.getResolvedPath()).isEqualTo("/usr/bin/true");
        assertThat(e.getArgvTruncated()).isEqualTo("true --flag");
    }

    @Test
    void 접속_기록에는_사람이_읽을_수_있는_목적지_주소가_남는다() {
        AuditEvent inet = only(base(1).setConnect(ConnectEvent.newBuilder()
                .setFamily(ConnectEvent.Family.FAMILY_INET)
                .setAddr(ByteString.copyFrom(new byte[]{10, 0, 0, 5})).setPort(443)).build());
        AuditEvent unix = only(base(2).setConnect(ConnectEvent.newBuilder()
                .setFamily(ConnectEvent.Family.FAMILY_UNIX).setSunPath("/run/systemd/private")).build());

        assertThat(inet.getDestination()).isEqualTo("10.0.0.5:443");
        assertThat(unix.getDestination()).isEqualTo("/run/systemd/private");
    }

    @Test
    void 무영장_접속은_감사기록과_무영장세션_두_곳에_함께_남는다() {
        Batch b = map(unwarranted(9));

        AuditEvent e = b.events().getFirst();
        assertThat(e.getWarrantId()).isZero();
        assertThat(e.getKernelSubjectId()).isNull();  // 0 은 "주체 없음"
        assertThat(e.getCgroupId()).isEqualTo(7594L);  // process 가 없으니 payload 에서

        UnwarrantedSession s = b.unwarrantedSessions().getFirst();
        assertThat(s.getNodeId()).isEqualTo(NODE);
        assertThat(s.getSeqEpoch()).isEqualTo(EPOCH);
        assertThat(s.getNodeSeq()).isEqualTo(9);
        assertThat(s.getObservedAt()).isEqualTo(T);
        assertThat(s.getLoginAccount()).isEqualTo("ec2-user");
        assertThat(s.getSourceAddress()).isEqualTo("10.0.0.5");
        assertThat(s.getCgroupId()).isEqualTo(7594);
        assertThat(s.getReason()).isEqualTo("NO_KEY");  // 접두사 REASON_ 없이
        assertThat(s.getSshKeyFingerprint()).isNull();  // proto 의 빈 문자열은 "없음"
    }

    @Test
    void 무영장_접속이_아니면_무영장세션은_생기지_않는다() {
        assertThat(map(base(1).setExec(ExecEvent.getDefaultInstance()).build()).unwarrantedSessions()).isEmpty();
    }

    private static AuditProtos.AuditEvent warranted(long seq) {
        return AuditProtos.AuditEvent.newBuilder()
                .setNodeSeq(seq).setWallTsUnixNs(T_NS)
                .setHook(Hook.HOOK_AGENT).setVerdict(AuditProtos.Verdict.VERDICT_ALLOW).setMode(Mode.MODE_DRYRUN)
                .setOrigin(Origin.ORIGIN_AGENT).setTagSource(TagSource.TAG_CGROUP)
                .setWarrantId(9).setSubjectId(42).setPolicyId(7)
                .setWarrantedSession(WarrantedSessionEvent.newBuilder()
                        .setLoginAccount("ec2-user").setSourceAddress("10.0.0.5").setCgroupId(7594)
                        .setSessionId("c1").setSshKeyFingerprint("SHA256:abc"))
                .build();
    }

    // 무영장 세션과 짝을 이뤄 「조직 전체 SSH 접속 현황」이 된다.
    @Test
    void 영장_세션은_감사기록과_영장세션_두_곳에_함께_남는다() {
        Batch b = map(warranted(9));

        AuditEvent e = b.events().getFirst();
        assertThat(e.getType()).isEqualTo(AuditEventType.WARRANTED_SESSION);
        assertThat(e.getWarrantId()).isEqualTo(9);
        assertThat(e.getCgroupId()).isEqualTo(7594L);  // process 가 없으니 payload 에서
        assertThat(b.unwarrantedSessions()).isEmpty();

        WarrantedSession s = b.warrantedSessions().getFirst();
        assertThat(s.getNodeId()).isEqualTo(NODE);
        assertThat(s.getSeqEpoch()).isEqualTo(EPOCH);
        assertThat(s.getNodeSeq()).isEqualTo(9);
        assertThat(s.getObservedAt()).isEqualTo(T);
        assertThat(s.getWarrantId()).isEqualTo(9);
        assertThat(s.getKernelSubjectId()).isEqualTo(42);
        assertThat(s.getMode()).isEqualTo("DRYRUN");  // 접두사 MODE_ 없이
        assertThat(s.getLoginAccount()).isEqualTo("ec2-user");
        assertThat(s.getSourceAddress()).isEqualTo("10.0.0.5");
        assertThat(s.getSshKeyFingerprint()).isEqualTo("SHA256:abc");
        assertThat(s.getCgroupId()).isEqualTo(7594);
    }

    // 영장 번호 없이 「영장 세션」이라고 하면 누구 영장인지 모르는 줄이 현황에 섞인다.
    @Test
    void 영장_번호가_없는_영장_세션은_거부된다() {
        assertThatThrownBy(() -> map(warranted(1).toBuilder().setWarrantId(0).build()))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void 유실_구간이_옮겨지고_빠진_건수를_모르면_비워둔다() {
        AuditBatch batch = AuditBatch.newBuilder().setSeqEpoch(EPOCH)
                .addGaps(GapReport.newBuilder().setFromUnixNs(T_NS).setToUnixNs(T_NS + 5_000_000_000L)
                        .setDroppedCount(38).setDroppedCountKnown(true).setCause(GapReport.Cause.CAUSE_RINGBUF_OVERFLOW))
                .addGaps(GapReport.newBuilder().setFromUnixNs(T_NS).setToUnixNs(T_NS + 1)
                        .setDroppedCountKnown(false).setCause(GapReport.Cause.CAUSE_AGENT_DOWN))
                .build();

        var gaps = AuditProtoMapper.toBatch(NODE, batch).gaps();
        EventGap known = gaps.get(0);
        assertThat(known.getNodeId()).isEqualTo(NODE);
        assertThat(known.getFrom()).isEqualTo(T);
        assertThat(known.getTo()).isEqualTo(T.plusSeconds(5));
        assertThat(known.getDroppedCount()).isEqualTo(38L);
        assertThat(known.getCause()).isEqualTo("RINGBUF_OVERFLOW");  // 접두사 CAUSE_ 없이
        assertThat(gaps.get(1).getDroppedCount()).isNull();  // 모름 ≠ 0
    }

    @Test
    void 노드_자기소개가_노드_정보로_옮겨진다() {
        NodeHello hello = NodeHello.newBuilder()
                .setHostname("node-a").setKernelVersion("7.0.0-15-generic").setBpfLsmEnabled(true)
                .setAgentVersion("warrantd 0.1.0").setBootedAtUnixNs(T_NS)
                .addAttachedHooks(Hook.HOOK_SCHED_PROCESS_FORK).addAttachedHooks(Hook.HOOK_BPRM_CHECK_SECURITY)
                .build();

        assertThat(AuditProtoMapper.toReport(hello, EPOCH)).isEqualTo(new Report(
                "node-a", "7.0.0-15-generic", true, "warrantd 0.1.0",
                Set.of("HOOK_SCHED_PROCESS_FORK", "HOOK_BPRM_CHECK_SECURITY"), T, EPOCH));
    }

    @Test
    void 무슨_일인지_내용이_없는_기록은_거부된다() {
        assertThatThrownBy(() -> map(base(1).build())).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void 발생_시각이_없는_기록은_거부된다() {
        // 0 을 받으면 1970 년 파티션에 조용히 들어간다
        assertThatThrownBy(() -> map(base(1).setWallTsUnixNs(0).setExec(ExecEvent.getDefaultInstance()).build()))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void 어디서_나온_기록인지_모르면_거부된다() {
        assertThatThrownBy(() -> map(base(1).setOrigin(Origin.ORIGIN_UNSPECIFIED)
                .setExec(ExecEvent.getDefaultInstance()).build()))
                .isInstanceOf(IllegalArgumentException.class);
    }

    private static AuditBatch withWrites(WriteAggregate.Builder... writes) {
        AuditBatch.Builder b = AuditBatch.newBuilder().setSeqEpoch(EPOCH).setLastNodeSeq(1).addEvents(unwarranted(1));
        for (WriteAggregate.Builder w : writes) {
            b.addWriteAggregates(w);
        }
        return b.build();
    }

    private static WriteAggregate.Builder write() {
        return WriteAggregate.newBuilder()
                .setWarrantId(7).setBucketStartUnixNs(T_NS).setBucketNs(60_000_000_000L).setAllowedCount(12);
    }

    @Test
    void 쓰기_허용_집계는_노드_영장_막대_건수로_바뀐다() {
        Batch b = AuditProtoMapper.toBatch(NODE, withWrites(write()));

        assertThat(b.writeAggregates()).containsExactly(
                new io.seswar.warrant.audit.store.WriteAggregate(NODE, 7, T, 60_000_000_000L, 12));
        assertThat(b.events()).hasSize(1);  // 같은 배치의 이벤트는 그대로
    }

    @Test
    void 영장_번호가_없는_쓰기_집계는_거부된다() {
        assertThatThrownBy(() -> AuditProtoMapper.toBatch(NODE, withWrites(write().setWarrantId(0))))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("warrant_id");
    }

    @Test
    void 막대_폭이나_시작이_비었거나_건수가_u63을_넘으면_거부된다() {
        assertThatThrownBy(() -> AuditProtoMapper.toBatch(NODE, withWrites(write().setBucketNs(0))))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("bucket_ns");
        assertThatThrownBy(() -> AuditProtoMapper.toBatch(NODE, withWrites(write().setBucketStartUnixNs(0))))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("bucket_start");
        // fixed64 를 Java 가 부호 있는 long 으로 읽는다. 음수로 저장되면 집계가 거꾸로 간다
        assertThatThrownBy(() -> AuditProtoMapper.toBatch(NODE, withWrites(write().setAllowedCount(-1))))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("18446744073709551615");
    }
}
