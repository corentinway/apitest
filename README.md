## Base de données

Le projet inclut une bdd "sqlite.test.db" qui s'initialise au lancement de l'appli (voir DataInitializationConfig.java)

## API REST

Gestion du JWT (clé enregistrée dans application.properties) :

* POST http://localhost:8080/api/auth/login → connexion avec username/mot de passe, génère le token (le user id est inclus dans le payload)
* POST http://localhost:8080/api/auth/validate → validation du token

Les autres endpoints implémentent tous le CRUD :
* http://localhost:8080/api/accounts → pour interagir avec les comptes (attributs : id, name, amount, clientId)
* http://localhost:8080/api/clients → pour interagir avec les clients (attributs : id, legalEntity)
* http://localhost:8080/api/users → pour interagir avec les utilisateurs (attributs : id, username, password, clientId)