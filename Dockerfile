FROM python:3.15.2-slim

WORKDIR /app

COPY requirements.txt main.py ./
RUN pip install --no-cache-dir -r requirements.txt
RUN opentelemetry-bootstrap -a install

ENV OTEL_SERVICE_NAME="GitHub Token Broker"
ENV OTEL_TRACES_EXPORTER=otlp_proto_http
ENV OTEL_METRICS_EXPORTER=otlp_proto_http
ENV OTEL_LOGS_EXPORTER=otlp_proto_http
ENV OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
ENV OTEL_PYTHON_LOGGING_AUTO_INSTRUMENTATION_ENABLED=true
ENV OTEL_EXPERIMENTAL_RESOURCE_DETECTORS=otel,process,host,os,aws_ec2,aws_ecs,aws_eks,aws_elastic_beanstalk,aws_lambda,azure_aks,azure_app_service,azure_functions,azure_vm,gcp

EXPOSE 8080
ENV PORT=8080

CMD ["sh", "-c", "exec opentelemetry-instrument gunicorn --bind 0.0.0.0:${PORT} --workers 1 --threads 8 main:app"]
