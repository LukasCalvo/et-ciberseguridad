// Pipeline CI/CD con pruebas de seguridad automatizadas para la EFT.
// Basado en la guia 3.3.3 (Deploy) y 3.2.2 (pruebas automatizadas).
//
// Etapas:
//   Build            -> construye la imagen Docker de la app segura.
//   Test             -> pruebas de regresion de seguridad (unittest).
//   Analyze          -> analisis estatico basico (compilacion / py_compile).
//   Dependency Check -> revisa dependencias (pip check / pip list / pip-audit).
//   Deploy           -> levanta la app con Docker Compose.
//   Security Test    -> OWASP ZAP (DAST) contra la app desplegada.

pipeline {
    agent any

    options {
        disableConcurrentBuilds()
        timestamps()
    }

    stages {
        stage('Build') {
            steps {
                sh 'docker build -t eft-flask:local .'
            }
        }

        stage('Test') {
            steps {
                sh 'docker run --rm eft-flask:local python -m unittest -v test_app'
            }
        }

        stage('Analyze') {
            steps {
                sh 'docker run --rm eft-flask:local python -X pycache_prefix=/tmp/eft-pycache -m py_compile app_seguro.py create_db_seguro.py'
            }
        }

        stage('Dependency Check') {
            steps {
                sh 'docker run --rm eft-flask:local python -m pip check'
                sh 'docker run --rm eft-flask:local python -m pip list'
                // pip-audit revisa CVEs conocidas en las dependencias.
                // Si prefieres no fallar el build por hallazgos, deja el "|| true".
                sh '''
                    docker run --rm eft-flask:local sh -c "python -m pip install --no-cache-dir pip-audit >/dev/null 2>&1 && python -m pip_audit" || true
                '''
            }
        }

        stage('Deploy') {
            steps {
                sh 'docker compose up -d --wait --wait-timeout 60'
                sh 'docker compose ps'
            }
        }

        stage('Security Test') {
            steps {
                script {
                    int zapStatus = sh(
                        returnStatus: true,
                        script: '''
                            report_dir="$PWD/zap-reports/$BUILD_NUMBER"
                            install -d -m 2775 "$report_dir"

                            docker run --rm \
                              --network eft-flask_default \
                              --group-add "$(stat -c %g "$report_dir")" \
                              -v "$report_dir:/zap/wrk:rw" \
                              ghcr.io/zaproxy/zaproxy:stable \
                              zap-baseline.py -t http://app:5000/ -r zap-report.html
                        '''
                    )

                    archiveArtifacts(
                        artifacts: "zap-reports/${env.BUILD_NUMBER}/zap-report.html",
                        allowEmptyArchive: true
                    )

                    if (zapStatus == 2) {
                        unstable('ZAP termino con advertencias. Revisar el informe archivado.')
                    } else if (zapStatus != 0) {
                        error("ZAP termino con codigo ${zapStatus}. Revisar la consola.")
                    }
                }
            }
        }
    }

    post {
        always {
            sh 'docker compose down || true'
        }
    }
}
