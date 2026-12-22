# How to setup pwndocker and running it

## Clone the pwndocker repo

- git clone https://github.com/skysider/pwndocker.git

## Enabling local files to be seen on the docker container

- navigate into pwndocker
- open `docker-compose.yml`
- add this to the end of yml file:

```yml
		volumes:
      - ./work:/ctf/work # <<-- host ./work mapped to /ctf/work in container
    stdin_open: true
    tty: true
```

- at the root of pwndocker, `mkdir -p work`
- add files into `work` folder if you want to run files on the docker container

## Starting the docker container (cwd must have pwndocker)

- docker-compose up -d

## Starting the linux environment

- docker exec -it pwn_test /bin/bash

## Closing the docker container

- docker-compose down
