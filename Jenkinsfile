pipeline {
    agent any

    environment {
        GHCR_CREDENTIALS_ID = 'ghcr-credentials'
        GITHUB_USER         = 'thathsarabandara'
        IMAGE_NAME          = "ghcr.io/${GITHUB_USER}/06-rex-auth-service"
        IMAGE_TAG           = "${env.BUILD_NUMBER}"

        APP_ENV = 'test'
        MYSQL_HOST = '127.0.0.1'
        MYSQL_PORT = '3306'
        MYSQL_DATABASE = 'rex_auth_test'
        MYSQL_USER = 'rex_user'
        MYSQL_PASSWORD = 'rex_password'
        REDIS_URL = 'redis://127.0.0.1:6379/0'
        JWT_SECRET_KEY = 'jenkins-test-secret'
        JWT_ALGORITHM = 'HS256'
        JWT_ISSUER = 'rex-auth-service'
        JWT_AUDIENCE = 'rex-platform'
        ACCESS_TOKEN_EXPIRE_HOURS = '24'
        REFRESH_TOKEN_EXPIRE_DAYS = '30'
        OTP_EXPIRE_MINUTES = '10'
        OTP_MAX_ATTEMPTS = '5'
        OTP_RESEND_COOLDOWN_SECONDS = '60'
        RESET_TOKEN_EXPIRE_MINUTES = '30'
        FRONTEND_RESET_PASSWORD_URL = 'https://example.com/reset-password'
        KAFKA_BOOTSTRAP_SERVERS = 'localhost:9092'
        KAFKA_CLIENT_ID = 'rex-auth-service-jenkins'
        MINIO_ENDPOINT = 'localhost:9000'
        MINIO_ACCESS_KEY = 'test'
        MINIO_SECRET_KEY = 'test'
        MINIO_BUCKET = 'rex-profile-images'
        MINIO_SECURE = 'false'
    }

    stages {

        stage('Checkout') {
            steps {
                echo 'Checking out source code from SCM...'
                checkout scm
            }
        }

        stage('Environment') {
            steps {
                echo 'Verifying runtime tools are available...'
                sh '''
                    python3 --version
                    pip3 --version
                    docker --version
                '''
            }
        }

        stage('Install Dependencies') {
            steps {
                echo 'Creating virtual environment and installing dependencies...'
                sh '''
                    python3 -m venv venv
                    . venv/bin/activate
                    python -m pip install --upgrade pip
                    pip install -r requirements.txt -r requirements-dev.txt
                '''
            }
        }

        stage('Lint') {
            steps {
                echo 'Running lint...'
                sh '''
                    . venv/bin/activate
                    ruff check .
                    mypy app
                '''
            }
        }

        stage('Test') {
            steps {
                echo 'Running tests...'
                sh '''
                    . venv/bin/activate
                    pytest -q
                '''
            }
        }

        stage('Build') {
            steps {
                echo "Building Docker image: ${IMAGE_NAME}:${IMAGE_TAG}"
                sh """
                    docker build -t ${IMAGE_NAME}:${IMAGE_TAG} .
                    docker tag  ${IMAGE_NAME}:${IMAGE_TAG} ${IMAGE_NAME}:latest
                    docker tag  ${IMAGE_NAME}:${IMAGE_TAG} ${IMAGE_NAME}:main
                """
            }
        }

        stage('Push') {
            when {
                branch 'main'
            }
            steps {
                echo "Pushing to GitHub Container Registry: ${IMAGE_NAME}"
                withCredentials([usernamePassword(
                    credentialsId: GHCR_CREDENTIALS_ID,
                    usernameVariable: 'GHCR_USER',
                    passwordVariable: 'GHCR_TOKEN'
                )]) {
                    sh """
                        echo "\${GHCR_TOKEN}" | docker login ghcr.io -u "\${GHCR_USER}" --password-stdin
                        docker push ${IMAGE_NAME}:${IMAGE_TAG}
                        docker push ${IMAGE_NAME}:latest
                        docker push ${IMAGE_NAME}:main
                        echo "Pushed ${IMAGE_NAME}:${IMAGE_TAG}, ${IMAGE_NAME}:latest, and ${IMAGE_NAME}:main"
                    """
                }
            }
        }

    }

    post {
        always {
            sh 'docker logout ghcr.io || true'
            cleanWs()
        }
        success {
            echo "Pipeline SUCCESS — ${IMAGE_NAME}:${IMAGE_TAG} is live on GHCR!"
        }
        failure {
            echo 'Pipeline FAILED — check console output above for details.'
        }
    }
}
