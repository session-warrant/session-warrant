package io.seswar.warrant.node.enroll;

import com.google.protobuf.ByteString;
import io.grpc.Status;
import io.grpc.stub.StreamObserver;
import io.seswar.warrant.proto.AgentProtos.GetCaRequest;
import io.seswar.warrant.proto.AgentProtos.GetCaResponse;
import io.seswar.warrant.proto.AgentProtos.JoinRequest;
import io.seswar.warrant.proto.AgentProtos.JoinResponse;
import io.seswar.warrant.proto.NodeEnrollmentServiceGrpc;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.security.cert.CertificateEncodingException;

/**
 * 노드 등록 gRPC. 클라이언트 인증서 없이 부를 수 있는 유일한 서비스다(GrpcConfig 가 이것만 통과시킨다).
 * 토큰 · CSR 검사는 {@link NodeEnrollmentService}, 이 클래스는 상태 코드로 옮기기만 한다.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class NodeEnrollmentGrpcService extends NodeEnrollmentServiceGrpc.NodeEnrollmentServiceImplBase {

    private final NodeCa ca;
    private final NodeEnrollmentService enrollment;

    @Override
    public void getCa(GetCaRequest request, StreamObserver<GetCaResponse> out) {
        if (!ca.enabled()) {
            out.onError(Status.FAILED_PRECONDITION.withDescription("node enrollment is off on this server").asRuntimeException());
            return;
        }
        try {
            out.onNext(GetCaResponse.newBuilder().setCaDer(ByteString.copyFrom(ca.certificate().getEncoded())).build());
            out.onCompleted();
        } catch (CertificateEncodingException e) {
            out.onError(Status.INTERNAL.withDescription("CA encoding").asRuntimeException());
        }
    }

    @Override
    public void join(JoinRequest request, StreamObserver<JoinResponse> out) {
        try {
            var j = enrollment.join(request.getToken(), request.getCsrDer().toByteArray());
            out.onNext(JoinResponse.newBuilder()
                    .setCertificateDer(ByteString.copyFrom(j.certificate().getEncoded()))
                    .setCaDer(ByteString.copyFrom(j.ca().getEncoded()))
                    .setSigningKeyId(j.signingKeyId())
                    .setSigningKeyPem(j.signingKeyPem())
                    .build());
            out.onCompleted();
        } catch (NodeEnrollmentService.Refused e) {
            out.onError(Status.PERMISSION_DENIED.withDescription(e.getMessage()).asRuntimeException());
        } catch (IllegalArgumentException e) {
            out.onError(Status.INVALID_ARGUMENT.withDescription(e.getMessage()).asRuntimeException());
        } catch (IllegalStateException e) {
            log.warn("join failed", e);
            out.onError(Status.FAILED_PRECONDITION.withDescription(e.getMessage()).asRuntimeException());
        } catch (CertificateEncodingException e) {
            out.onError(Status.INTERNAL.withDescription("certificate encoding").asRuntimeException());
        }
    }
}
