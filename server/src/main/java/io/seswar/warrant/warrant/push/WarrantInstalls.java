package io.seswar.warrant.warrant.push;

import io.seswar.warrant.warrant.store.WarrantRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.List;

/** 노드별 영장 적용 결과(V12). warrantd 가 보고하고, 콘솔이 영장 옆에 보여 준다. */
@Component
@RequiredArgsConstructor
public class WarrantInstalls {

    private static final int MAX_ERROR = 500;

    private final JdbcTemplate jdbc;
    private final WarrantRepository warrants;

    public record Install(String hostname, int revision, boolean installed, String error, Instant reportedAt) {
    }

    /**
     * Called by WarrantPushGrpcService.reportInstall. Only a target host of that warrant may report on it;
     * anything else is ignored and false is returned. A report for an older revision never overwrites a newer one.
     */
    public boolean record(String identity, String hostname, long warrantId, int revision, boolean installed, String error) {
        boolean target = warrants.findByWarrantId(warrantId).map(w -> w.getTargetHosts().contains(hostname)).orElse(false);
        if (!target) {
            return false;
        }
        String e = installed || error == null ? null : error.substring(0, Math.min(error.length(), MAX_ERROR));
        jdbc.update("""
                INSERT INTO warrant_install (warrant_id, hostname, node_identity, revision, installed, error, reported_at)
                VALUES (?, ?, ?, ?, ?, ?, now())
                ON CONFLICT (warrant_id, hostname) DO UPDATE
                   SET node_identity = excluded.node_identity, revision = excluded.revision,
                       installed = excluded.installed, error = excluded.error, reported_at = excluded.reported_at
                 WHERE warrant_install.revision <= excluded.revision
                """, warrantId, hostname, identity, revision, installed, e);
        return true;
    }

    // Called by WarrantViews for each warrant it renders.
    public List<Install> of(long warrantId) {
        return jdbc.query("SELECT hostname, revision, installed, error, reported_at FROM warrant_install WHERE warrant_id = ? ORDER BY hostname",
                (rs, i) -> new Install(rs.getString(1), rs.getInt(2), rs.getBoolean(3), rs.getString(4),
                        rs.getTimestamp(5).toInstant()), warrantId);
    }
}
